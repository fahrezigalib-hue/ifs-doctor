#!/usr/bin/env python3
"""Tests for ifs-doctor. Run: python3 -m unittest discover tests -v"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ifs_doctor as doc

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")

CLEAN = """
[virtual=x86_64,raw] .bootstrap = {
    startup-x86
    PATH=/proc/boot procnto-smp-instr
}
[+script] .script = {
    devc-pty &
    waitfor /dev/console
    reopen
    esh
}
[type=link] /usr/lib/ldqnx-64.so.2=/proc/boot/libc.so
libc.so
devc-pty
esh
"""


def analyze(text, **kw):
    entries, parse_findings = doc.parse_buildfile(text)
    findings, total = doc.check(entries, **kw)
    return entries, parse_findings + findings, total


def rules(findings):
    return {f.rule for f in findings}


class TestParser(unittest.TestCase):
    def test_inline_and_attrs(self):
        entries, findings = doc.parse_buildfile(CLEAN)
        targets = [e.target for e in entries]
        self.assertIn(".bootstrap", targets)
        self.assertIn(".script", targets)
        script = next(e for e in entries if e.target == ".script")
        self.assertIn("waitfor", script.inline)
        self.assertEqual(findings, [])

    def test_sticky_attributes(self):
        entries, _ = doc.parse_buildfile("[uid=7]\nfile_a\nfile_b\n")
        self.assertEqual(entries[0].attrs["uid"], "7")
        self.assertEqual(entries[1].attrs["uid"], "7")

    def test_unknown_attribute_warns(self):
        _, findings = doc.parse_buildfile("[perm=0644] file_a\n")
        self.assertIn("IFS011", rules(findings))

    def test_split_brackets_warn(self):
        _, findings = doc.parse_buildfile("[uid=0] [gid=0] file_a\n")
        self.assertIn("IFS012", rules(findings))

    def test_script_commands_skip_env_and_modifiers(self):
        cmds = [c for c, _ in doc.script_commands(
            "[+session] PATH=/proc/boot esh\nio-sock -d e1000 &\n")]
        self.assertEqual(cmds, ["esh", "io-sock"])


class TestChecks(unittest.TestCase):
    def test_clean_buildfile_scores_a(self):
        _, findings, _ = analyze(CLEAN)
        self.assertEqual(findings, [])
        self.assertEqual(doc.grade(findings), (100, "A"))

    def test_script_binary_missing_from_image(self):
        text = CLEAN.replace("    esh\n", "    esh\n    watchdog_mgr &\n")
        _, findings, _ = analyze(text)
        self.assertIn("IFS001", rules(findings))

    def test_old_loader_name(self):
        text = CLEAN.replace("ldqnx-64.so.2", "ldqnx.so.1")
        _, findings, _ = analyze(text)
        self.assertIn("IFS002", rules(findings))

    def test_deprecated_io_pkt(self):
        text = CLEAN + "\nio-pkt-v6-hc\n"
        _, findings, _ = analyze(text)
        self.assertIn("IFS003", rules(findings))

    def test_duplicate_target(self):
        text = CLEAN + "\n/bin/app=./app_v1\n/bin/app=./app_v2\n"
        _, findings, _ = analyze(text)
        self.assertIn("IFS004", rules(findings))

    def test_world_writable_and_setuid(self):
        text = CLEAN + "\n[perms=0666] /etc/x.conf=./x.conf\n" \
                       "[perms=4755] /bin/app=./app\n"
        _, findings, _ = analyze(text)
        self.assertIn("IFS006", rules(findings))
        self.assertIn("IFS007", rules(findings))

    def test_debug_service(self):
        _, findings, _ = analyze(CLEAN + "\nqconn\n")
        self.assertIn("IFS008", rules(findings))

    def test_reopen_without_waitfor(self):
        text = CLEAN.replace("    waitfor /dev/console\n", "")
        _, findings, _ = analyze(text)
        self.assertIn("IFS009", rules(findings))

    def test_missing_bootstrap(self):
        _, findings, _ = analyze("libc.so\n")
        self.assertIn("IFS010", rules(findings))

    def test_missing_host_file_and_size(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "app"), "wb") as fh:
                fh.write(b"x" * 2048)
            text = CLEAN + "\n/bin/app=./app\n/bin/ghost=./ghost\n"
            _, findings, total = analyze(text, root=root)
            self.assertIn("IFS005", rules(findings))
            self.assertGreaterEqual(total, 2048)

    def test_budget(self):
        _, findings, _ = analyze(CLEAN, budget=10)
        self.assertIn("IFS013", rules(findings))


class TestFix(unittest.TestCase):
    def test_fix_broken_example(self):
        with open(os.path.join(EXAMPLES, "qemu-x86_64-broken.build")) as fh:
            text = fh.read()
        _, findings, _ = analyze(text)
        fixed, applied = doc.apply_fixes(text, findings)
        self.assertIn("ldqnx-64.so.2", fixed)
        self.assertNotIn("io-pkt", fixed)
        self.assertIn("waitfor /dev/console", fixed)
        self.assertNotIn("perms=0666", fixed)
        self.assertGreaterEqual(len(applied), 4)
        # re-check: fixed rules are gone
        _, after, _ = analyze(fixed)
        self.assertNotIn("IFS002", rules(after))
        self.assertNotIn("IFS003", rules(after))
        self.assertNotIn("IFS009", rules(after))
        self.assertNotIn("IFS006", rules(after))


class TestCLI(unittest.TestCase):
    def run_cli(self, *argv):
        return subprocess.run(
            [sys.executable,
             os.path.join(os.path.dirname(__file__), "..", "ifs_doctor.py"),
             *argv], capture_output=True, text=True)

    def test_check_broken_exit_1(self):
        r = self.run_cli("check",
                         os.path.join(EXAMPLES, "qemu-x86_64-broken.build"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("IFS001", r.stdout)

    def test_check_clean_exit_0(self):
        r = self.run_cli("check",
                         os.path.join(EXAMPLES, "qemu-x86_64-clean.build"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_json_output(self):
        r = self.run_cli("check", "--json",
                         os.path.join(EXAMPLES, "qemu-x86_64-broken.build"))
        data = json.loads(r.stdout)
        self.assertEqual(data["tool"], "ifs-doctor")
        self.assertLess(data["score"], 100)

    def test_explain(self):
        r = self.run_cli("explain", "IFS001")
        self.assertEqual(r.returncode, 0)
        self.assertIn("not in the image", r.stdout)

    def test_missing_file_exit_2(self):
        r = self.run_cli("check", "/nonexistent/nope.build")
        self.assertEqual(r.returncode, 2)


if __name__ == "__main__":
    unittest.main()
