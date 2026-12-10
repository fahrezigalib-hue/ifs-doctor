#!/usr/bin/env python3
"""ifs-doctor — a boot-failure doctor for QNX mkifs buildfiles.

QNX OS images are described by mkifs buildfiles (*.build). The buildfile
decides what lands in the Image File System (IFS): the bootstrap, the boot
script, drivers, libraries and applications. mkifs itself only reports
problems it cannot build around; the classic beginner failures — a boot
script that launches a binary that was never added to the image, a missing
dynamic-loader symlink, a QNX 7.x driver name that no longer exists in
QNX 8.0, a console that is never waited for — all build fine and then
fail silently at boot, often with nothing on the serial console.

ifs-doctor parses a buildfile the way mkifs does (attributes, inline
files, links, environment assignments), cross-checks the boot script
against the image contents, applies QNX 8.0 migration and safety rules,
estimates the image size, and can write a corrected buildfile with --fix.

Host tool for QNX SDP 8.0 (QNX Everywhere). Python 3.9+, standard
library only. Runs on Linux, macOS and Windows; no SDP install required.

Usage:
    ifs-doctor check image.build [--root DIR] [--json] [--strict]
    ifs-doctor fix   image.build [-o fixed.build]
    ifs-doctor explain RULE_ID
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field

__version__ = "1.0.0"

# ---------------------------------------------------------------------------
# QNX knowledge base
# ---------------------------------------------------------------------------

# Attributes documented for mkifs buildfiles (QNX SDP Utilities Reference).
KNOWN_ATTRIBUTES = {
    # boolean (+name / -name)
    "bigendian", "boot", "cachesymbols", "chain", "code", "compress",
    "default", "directory", "dontfollow", "executable", "followlink",
    "glob", "keeplinked", "keepsection", "keyfile", "link", "load",
    "optional", "physical", "raw", "readonly", "reboot", "script",
    "session", "shared", "startup", "strip", "text", "verbose",
    # value (name=value)
    "align", "autoso", "blocksize", "compress", "cpuid", "data", "entry",
    "gid", "image", "keepsection", "link", "module", "perms", "prefix",
    "pri", "search", "type", "uid", "virtual",
}

# QNX 7.x names that were removed or renamed in QNX 8.0.
DEPRECATED_80 = {
    "io-pkt": "io-sock",
    "io-pkt-v4": "io-sock",
    "io-pkt-v4-hc": "io-sock",
    "io-pkt-v6": "io-sock",
    "io-pkt-v6-hc": "io-sock",
    "ldqnx.so.1": "ldqnx-64.so.2",
    "ldqnx.so.2": "ldqnx-64.so.2",
    "procnto": "procnto-smp-instr (QNX 8.0 is 64-bit SMP by default)",
}

# Binaries that ship in every QNX image implicitly or are shell builtins;
# a boot script may reference them without an explicit buildfile entry.
IMPLICIT_BINARIES = {
    "procnto", "procnto-smp-instr", "startup-x86", "startup-aarch64",
    "echo", "cd", "export", "waitfor", "reopen", "display_msg",
    "if", "then", "else", "fi", "for", "while", "do", "done",
    "true", "false", "test", "[", "exec", "set", "umask", "mount",
}

# Debug/remote-access services that should never ship in a production image.
DEBUG_SERVICES = {
    "qconn", "telnetd", "ftpd", "pdebug", "gdb", "sshd", "inetd",
    "rlogin", "rshd", "tftpd",
}

SEVERITIES = ("error", "warning", "info")


@dataclass
class Entry:
    line: int
    target: str
    host: str | None = None          # host path, None for inline/link target
    inline: str | None = None        # inline file contents
    attrs: dict = field(default_factory=dict)
    raw: str = ""

    @property
    def is_link(self) -> bool:
        return self.attrs.get("type") == "link"

    @property
    def is_script(self) -> bool:
        return self.target == ".script" or "script" in self.attrs

    @property
    def basename(self) -> str:
        return os.path.basename(self.target.rstrip("/"))


@dataclass
class Finding:
    rule: str
    severity: str
    line: int
    message: str
    fix: str | None = None

    def as_dict(self):
        return {"rule": self.rule, "severity": self.severity,
                "line": self.line, "message": self.message, "fix": self.fix}


RULES = {
    "IFS001": ("Boot script launches a binary that is not in the image",
               "mkifs happily builds an image whose .script starts a program "
               "that was never added. At boot the shell prints 'not found' "
               "(or nothing, if the console is not up yet) and the system "
               "hangs. Add the binary to the buildfile or fix the script."),
    "IFS002": ("Missing dynamic loader symlink",
               "Dynamically linked QNX binaries need /usr/lib/ldqnx-64.so.2 "
               "pointing at /proc/boot/libc.so. Without it every program "
               "fails to start with a loader error. QNX 8.0 is 64-bit; the "
               "old ldqnx.so.1 name from 32-bit images no longer works."),
    "IFS003": ("QNX 7.x name removed/renamed in QNX 8.0",
               "QNX 8.0 dropped the io-pkt network stack in favour of "
               "io-sock and is 64-bit only. Buildfiles carried over from "
               "7.1 reference binaries that do not exist in the SDP 8.0 "
               "target tree, so mkifs fails or the driver never starts."),
    "IFS004": ("Duplicate target path in image",
               "Two entries claim the same path inside the IFS. mkifs keeps "
               "one of them; which one wins is easy to get wrong, so the "
               "image silently contains the wrong file."),
    "IFS005": ("Host file not found",
               "The buildfile references a file that does not exist under "
               "the search root. mkifs would fail the build; catching it "
               "here names the exact line before a long image build."),
    "IFS006": ("World-writable file in image",
               "perms with the other-write bit (…2/3/6/7) let any process "
               "modify the file. In a boot image that usually means a "
               "config or binary anyone can tamper with."),
    "IFS007": ("Setuid/setgid binary in image",
               "A setuid binary in the IFS runs with its owner's "
               "privileges. Sometimes intended, always worth a second "
               "look before shipping."),
    "IFS008": ("Debug/remote service in image",
               "qconn, telnetd, ftpd, pdebug and friends are development "
               "tools. Shipping them in a production image is a classic "
               "embedded-security finding."),
    "IFS009": ("No waitfor before console use",
               "Drivers create /dev/console asynchronously. A boot script "
               "that reopens or writes to the console without 'waitfor "
               "/dev/console' races the driver and can lose all output."),
    "IFS010": ("Missing .bootstrap or .script section",
               "A bootable IFS needs a [virtual=…] .bootstrap (startup + "
               "kernel) and usually a [+script] .script. Without them the "
               "image is data-only and will not boot."),
    "IFS011": ("Unknown buildfile attribute",
               "An attribute mkifs does not document. Usually a typo "
               "(e.g. [perm=] instead of [perms=]) that mkifs may ignore, "
               "silently dropping the setting you wanted."),
    "IFS012": ("Split attribute brackets",
               "[uid=0] [gid=0] file is wrong: mkifs expects all "
               "attributes for one file inside a single pair of brackets, "
               "[uid=0 gid=0] file."),
    "IFS013": ("Image size estimate over budget",
               "The summed size of host files exceeds the --budget limit. "
               "IFS images often must fit a fixed flash partition."),
    "IFS014": ("Boot script starts a debug service",
               "Even if the binary is intentional, starting a debug "
               "service from the boot script exposes it on every boot."),
    "IFS015": ("Syntax problem in buildfile line",
               "The line does not match mkifs buildfile grammar "
               "([attributes] target [= host | = { inline }])."),
}


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

ATTR_RE = re.compile(r"\[([^\]]*)\]")
ENV_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _parse_attrs(text: str, line: int, findings: list[Finding]) -> dict:
    attrs: dict = {}
    for token in text.split():
        conditional = token.startswith("?")
        if conditional:
            token = token[1:]
        if token.startswith(("+", "-")):
            name, value = token[1:], token[0] == "+"
        elif "=" in token:
            name, value = token.split("=", 1)
        else:
            name, value = token, True
        if name not in KNOWN_ATTRIBUTES:
            findings.append(Finding(
                "IFS011", "warning", line,
                f"unknown attribute [{token}] — typo? mkifs may ignore it"))
        attrs[name] = value
    return attrs


def parse_buildfile(text: str):
    """Parse mkifs buildfile text into (entries, findings).

    Handles comments, attribute lines that apply to subsequent files,
    per-file attributes, target=host, target={inline} (multi-line),
    type=link entries and environment assignments in inline scripts.
    """
    entries: list[Entry] = []
    findings: list[Finding] = []
    sticky: dict = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        raw = lines[i]
        i += 1
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        # strip trailing comment (space before # required by mkifs)
        if " #" in line and "{" not in line:
            line = line.split(" #", 1)[0].rstrip()

        attrs = dict(sticky)
        rest = line
        bracket_groups = 0
        while rest.startswith("["):
            m = ATTR_RE.match(rest)
            if not m:
                findings.append(Finding(
                    "IFS015", "error", lineno,
                    f"unterminated attribute bracket: {raw.strip()!r}"))
                rest = ""
                break
            bracket_groups += 1
            attrs.update(_parse_attrs(m.group(1), lineno, findings))
            rest = rest[m.end():].strip()
        if bracket_groups > 1 and rest:
            findings.append(Finding(
                "IFS012", "warning", lineno,
                "attributes split across multiple [...] groups; mkifs "
                "expects one group per file, e.g. [uid=0 gid=0] file"))
        if not rest:
            # attribute-only line: applies to all subsequent files
            sticky = attrs
            continue

        # file specification
        if "=" in rest:
            target, _, rhs = rest.partition("=")
            target, rhs = target.strip(), rhs.strip()
            if rhs.startswith("{"):
                body = [rhs[1:]]
                while "}" not in body[-1] and i < len(lines):
                    body.append(lines[i])
                    i += 1
                joined = "\n".join(body)
                inline = joined.rsplit("}", 1)[0].strip("\n")
                entries.append(Entry(lineno, target, inline=inline,
                                     attrs=attrs, raw=raw))
            elif rhs:
                entries.append(Entry(lineno, target, host=rhs,
                                     attrs=attrs, raw=raw))
            else:
                findings.append(Finding(
                    "IFS015", "error", lineno,
                    f"missing host path after '=' in: {raw.strip()!r}"))
        else:
            if len(rest.split()) > 1:
                findings.append(Finding(
                    "IFS015", "error", lineno,
                    f"cannot parse file specification: {raw.strip()!r}"))
                continue
            entries.append(Entry(lineno, rest, host=rest,
                                 attrs=attrs, raw=raw))
    return entries, findings


def script_commands(inline: str):
    """Yield (command, raw_line) for each command in a boot script."""
    for raw in inline.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(r"^\[[^\]]*\]\s*", "", line)      # [session] etc.
        for part in re.split(r"[;&|]+", line):
            tokens = part.strip().split()
            while tokens and ENV_RE.match(tokens[0]):
                tokens.pop(0)
            if tokens:
                yield os.path.basename(tokens[0]), raw.strip()


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check(entries, root=None, budget=None):
    findings: list[Finding] = []
    by_target: dict[str, Entry] = {}
    basenames: dict[str, Entry] = {}

    for e in entries:
        if e.target in by_target and not e.target.startswith("."):
            findings.append(Finding(
                "IFS004", "warning", e.line,
                f"duplicate target path {e.target} (first defined on "
                f"line {by_target[e.target].line}); mkifs keeps only one"))
        by_target.setdefault(e.target, e)
        basenames.setdefault(e.basename, e)

    # .bootstrap / .script presence
    targets = {e.target for e in entries}
    if ".bootstrap" not in targets:
        findings.append(Finding(
            "IFS010", "error", 1,
            "no .bootstrap section — image has no startup/kernel and "
            "will not boot (data-only IFS?)"))
    scripts = [e for e in entries if e.is_script and e.inline is not None]
    if ".script" not in targets:
        findings.append(Finding(
            "IFS010", "warning", 1,
            "no .script boot script — nothing starts after the kernel"))

    # dynamic loader symlink
    loader = by_target.get("/usr/lib/ldqnx-64.so.2")
    if loader is None:
        old = by_target.get("/usr/lib/ldqnx.so.1") or \
            by_target.get("/usr/lib/ldqnx.so.2")
        if old is not None:
            findings.append(Finding(
                "IFS002", "error", old.line,
                f"{old.target} is the 32-bit loader name; QNX 8.0 needs "
                f"[type=link] /usr/lib/ldqnx-64.so.2=/proc/boot/libc.so",
                fix="rename loader link to ldqnx-64.so.2"))
        else:
            findings.append(Finding(
                "IFS002", "error", 1,
                "no /usr/lib/ldqnx-64.so.2 loader symlink — dynamically "
                "linked programs will not start",
                fix="add: [type=link] /usr/lib/ldqnx-64.so.2=/proc/boot/libc.so"))

    total_size = 0
    for e in entries:
        name = e.basename
        if name in DEPRECATED_80 and not name.startswith("ldqnx"):
            findings.append(Finding(
                "IFS003", "error", e.line,
                f"{name} does not exist in QNX 8.0 — use "
                f"{DEPRECATED_80[name]}",
                fix=f"replace {name} with {DEPRECATED_80[name].split()[0]}"))
        if name in DEBUG_SERVICES:
            findings.append(Finding(
                "IFS008", "warning", e.line,
                f"debug/remote service {name} included in image — "
                f"remove before production"))
        perms = e.attrs.get("perms")
        if isinstance(perms, str):
            try:
                mode = int(perms, 8)
            except ValueError:
                findings.append(Finding(
                    "IFS015", "error", e.line,
                    f"perms={perms} is not valid octal"))
                mode = 0
            if mode & 0o002:
                findings.append(Finding(
                    "IFS006", "warning", e.line,
                    f"{e.target} is world-writable (perms={perms})",
                    fix=f"perms={mode & ~0o002:04o}"))
            if mode & 0o6000:
                findings.append(Finding(
                    "IFS007", "warning", e.line,
                    f"{e.target} is setuid/setgid (perms={perms})"))
        # host file existence + size
        if e.host and not e.is_link and not e.target.startswith("."):
            host_path = e.host
            if root and not os.path.isabs(host_path):
                host_path = os.path.join(root, host_path)
            if os.path.isfile(host_path):
                total_size += os.path.getsize(host_path)
            elif root is not None:
                findings.append(Finding(
                    "IFS005", "error", e.line,
                    f"host file not found: {e.host} (looked under {root})"))
        if e.inline is not None:
            total_size += len(e.inline.encode())

    # boot script cross-checks
    for script in scripts:
        cmds = list(script_commands(script.inline))
        cmd_names = [c for c, _ in cmds]
        for cmd, raw_line in cmds:
            if cmd in DEPRECATED_80:
                findings.append(Finding(
                    "IFS003", "error", script.line,
                    f"boot script starts {cmd}, removed in QNX 8.0 — "
                    f"use {DEPRECATED_80[cmd]}",
                    fix=f"replace {cmd} with {DEPRECATED_80[cmd].split()[0]}"))
            elif cmd in DEBUG_SERVICES:
                findings.append(Finding(
                    "IFS014", "warning", script.line,
                    f"boot script starts debug service {cmd} on every boot"))
            elif cmd not in basenames and cmd not in IMPLICIT_BINARIES \
                    and "/" not in cmd:
                findings.append(Finding(
                    "IFS001", "error", script.line,
                    f"boot script runs '{cmd}' but no such binary is in "
                    f"the image (script line: {raw_line!r}) — classic "
                    f"silent boot hang",
                    fix=f"add '{cmd}' to the buildfile or remove it "
                        f"from .script"))
        if "reopen" in cmd_names and "waitfor" not in cmd_names:
            findings.append(Finding(
                "IFS009", "warning", script.line,
                "boot script uses 'reopen' without 'waitfor /dev/console' "
                "first — console output races the serial driver",
                fix="add 'waitfor /dev/console' before 'reopen'"))

    if budget is not None and total_size > budget:
        findings.append(Finding(
            "IFS013", "error", 1,
            f"estimated image payload {total_size:,} bytes exceeds "
            f"budget {budget:,} bytes"))

    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.line))
    return findings, total_size


def grade(findings) -> tuple[int, str]:
    score = 100
    for f in findings:
        score -= {"error": 15, "warning": 5, "info": 1}[f.severity]
    score = max(0, score)
    letter = ("A" if score >= 90 else "B" if score >= 75 else
              "C" if score >= 60 else "D" if score >= 40 else "F")
    return score, letter


# ---------------------------------------------------------------------------
# --fix: write a corrected buildfile
# ---------------------------------------------------------------------------

def apply_fixes(text: str, findings: list[Finding]) -> tuple[str, list[str]]:
    """Apply safe, mechanical fixes; return (new_text, applied_descriptions)."""
    applied: list[str] = []
    out = text
    rules = {f.rule for f in findings}

    if "IFS002" in rules:
        if "ldqnx.so.1" in out or "ldqnx.so.2" in out:
            out = out.replace("/usr/lib/ldqnx.so.1",
                              "/usr/lib/ldqnx-64.so.2")
            out = out.replace("/usr/lib/ldqnx.so.2",
                              "/usr/lib/ldqnx-64.so.2")
            applied.append("renamed 32-bit loader link to ldqnx-64.so.2")
        elif "ldqnx-64.so.2" not in out:
            out = out.rstrip("\n") + \
                "\n[type=link] /usr/lib/ldqnx-64.so.2=/proc/boot/libc.so\n"
            applied.append("added missing ldqnx-64.so.2 loader symlink")

    if "IFS003" in rules:
        for old, new in (("io-pkt-v6-hc", "io-sock"), ("io-pkt-v4-hc", "io-sock"),
                         ("io-pkt-v6", "io-sock"), ("io-pkt-v4", "io-sock"),
                         ("io-pkt", "io-sock")):
            if old in out:
                out = out.replace(old, new)
                applied.append(f"replaced removed QNX 7.x {old} with {new}")

    if "IFS006" in rules:
        def _tighten(m):
            mode = int(m.group(1), 8)
            if mode & 0o002:
                applied.append(f"tightened perms={m.group(1)} to "
                               f"{mode & ~0o002:04o} (removed world-write)")
                return f"perms={mode & ~0o002:04o}"
            return m.group(0)
        out = re.sub(r"perms=([0-7]{3,4})", _tighten, out)

    if "IFS009" in rules and "waitfor /dev/console" not in out:
        out = re.sub(r"^(\s*)reopen\s*$",
                     r"\1waitfor /dev/console\n\1reopen",
                     out, count=1, flags=re.MULTILINE)
        applied.append("inserted 'waitfor /dev/console' before 'reopen'")

    return out, applied


# ---------------------------------------------------------------------------
# Reporting / CLI
# ---------------------------------------------------------------------------

def human_size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n} B"


def report_text(path, entries, findings, total_size):
    score, letter = grade(findings)
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in SEVERITIES}
    lines = [
        f"ifs-doctor {__version__} — {path}",
        f"entries: {len(entries)}   estimated payload: "
        f"{human_size(total_size)}   score: {score}/100 ({letter})",
        f"errors: {counts['error']}   warnings: {counts['warning']}",
        "",
    ]
    if not findings:
        lines.append("No problems found. This image should boot.")
    icon = {"error": "✗", "warning": "⚠", "info": "ℹ"}
    for f in findings:
        lines.append(f"{icon[f.severity]} {f.rule} line {f.line}: {f.message}")
        if f.fix:
            lines.append(f"    fix: {f.fix}")
    return "\n".join(lines)


def load(path):
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


def cmd_check(args) -> int:
    try:
        text = load(args.buildfile)
    except OSError as exc:
        print(f"ifs-doctor: cannot read {args.buildfile}: {exc}",
              file=sys.stderr)
        return 2
    entries, parse_findings = parse_buildfile(text)
    root = args.root
    if root is None and args.check_host:
        root = os.path.dirname(os.path.abspath(args.buildfile))
    findings, total = check(entries, root=root, budget=args.budget)
    findings = sorted(parse_findings + findings,
                      key=lambda f: (SEVERITIES.index(f.severity), f.line))
    score, letter = grade(findings)
    if args.json:
        print(json.dumps({
            "tool": "ifs-doctor", "version": __version__,
            "buildfile": args.buildfile, "entries": len(entries),
            "estimated_payload_bytes": total, "score": score,
            "grade": letter,
            "findings": [f.as_dict() for f in findings],
        }, indent=2))
    else:
        print(report_text(args.buildfile, entries, findings, total))
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    if errors or (args.strict and warnings):
        return 1
    return 0


def cmd_fix(args) -> int:
    try:
        text = load(args.buildfile)
    except OSError as exc:
        print(f"ifs-doctor: cannot read {args.buildfile}: {exc}",
              file=sys.stderr)
        return 2
    entries, parse_findings = parse_buildfile(text)
    findings, _ = check(entries)
    findings = parse_findings + findings
    fixed, applied = apply_fixes(text, findings)
    fixed_entries, fixed_parse = parse_buildfile(fixed)
    remaining_findings, _ = check(fixed_entries)
    remaining = [f for f in fixed_parse + remaining_findings
                 if f.severity == "error"]
    out_path = args.output or (args.buildfile + ".fixed")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(fixed)
    if applied:
        print(f"wrote {out_path} with {len(applied)} fix(es):")
        for a in applied:
            print(f"  - {a}")
    else:
        print(f"wrote {out_path} (no automatic fixes applied)")
    if remaining:
        print("still needs a human:")
        for f in remaining:
            print(f"  ✗ {f.rule} line {f.line}: {f.message}")
    return 0


def cmd_explain(args) -> int:
    rule = args.rule.upper()
    if rule not in RULES:
        print(f"unknown rule {rule}; known: {', '.join(sorted(RULES))}",
              file=sys.stderr)
        return 2
    title, body = RULES[rule]
    print(f"{rule} — {title}\n\n{body}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="ifs-doctor",
        description="Boot-failure doctor for QNX mkifs buildfiles "
                    "(QNX SDP 8.0 host tool).")
    parser.add_argument("--version", action="version",
                        version=f"ifs-doctor {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("check", help="analyze a buildfile")
    p.add_argument("buildfile", help="path to *.build file")
    p.add_argument("--root", help="host root to resolve file references "
                                   "against (enables missing-file check)")
    p.add_argument("--check-host", action="store_true",
                   help="resolve host files relative to the buildfile dir")
    p.add_argument("--budget", type=int,
                   help="image payload budget in bytes")
    p.add_argument("--json", action="store_true", help="JSON output for CI")
    p.add_argument("--strict", action="store_true",
                   help="exit 1 on warnings too")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("fix", help="write a corrected buildfile")
    p.add_argument("buildfile")
    p.add_argument("-o", "--output", help="output path "
                                          "(default: <buildfile>.fixed)")
    p.set_defaults(func=cmd_fix)

    p = sub.add_parser("explain", help="explain a rule, e.g. IFS001")
    p.add_argument("rule")
    p.set_defaults(func=cmd_explain)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
