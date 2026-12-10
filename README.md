# ifs-doctor — a boot-failure doctor for QNX mkifs buildfiles

**QNX Global Hackathon · Developer Tooling & Host Tools**

Your QNX image builds. You boot it in QEMU. Nothing on the serial console —
or a shell that dies, a network stack that never starts, a daemon that
silently isn't there. `mkifs` built exactly what the buildfile said; the
buildfile was wrong in ways `mkifs` has no reason to flag.

**ifs-doctor** parses your `mkifs` buildfile the way `mkifs` does —
attributes, inline files, links, sticky attribute lines — then cross-checks
the boot script against the image contents and applies QNX 8.0 migration
and safety rules, *before* you build and boot. It can also write a
corrected buildfile for the mechanical fixes.

```console
$ python3 ifs_doctor.py check examples/qemu-x86_64-broken.build
ifs-doctor 1.0.0 — examples/qemu-x86_64-broken.build
entries: 15   estimated payload: 256 B   score: 30/100 (F)
errors: 3   warnings: 5

✗ IFS003 line 9: boot script starts io-pkt-v6-hc, removed in QNX 8.0 — use io-sock
    fix: replace io-pkt-v6-hc with io-sock
✗ IFS001 line 9: boot script runs 'watchdog_mgr' but no such binary is in
  the image (script line: 'watchdog_mgr --kick 5 &') — classic silent boot hang
    fix: add 'watchdog_mgr' to the buildfile or remove it from .script
✗ IFS002 line 21: /usr/lib/ldqnx.so.1 is the 32-bit loader name; QNX 8.0
  needs [type=link] /usr/lib/ldqnx-64.so.2=/proc/boot/libc.so
...
```

## The problem it solves

Buildfiles carried over from QNX 7.1 — or written by a newcomer following
an old tutorial — fail at boot, not at build time:

- the boot script launches a binary that was never added to the image
- the dynamic-loader symlink still uses the 32-bit name (`ldqnx.so.1`)
- `io-pkt*` network drivers that no longer exist in QNX 8.0 (`io-sock` now)
- `reopen` without `waitfor /dev/console`, so console output races the driver
- duplicate target paths, world-writable configs, setuid binaries,
  debug services (`qconn`, `telnetd`, …) shipped to production

Each one costs a build–boot–stare-at-a-dead-console cycle. ifs-doctor
catches them in milliseconds on the host, names the line, explains the
rule (`explain IFS001`), and fixes the mechanical ones for you.

## Features

- **Real buildfile parser** — per-file and sticky attributes, inline
  `{ … }` files (`.bootstrap`, `.script`), `type=link`, `target=host`,
  comments, conditional attributes.
- **Boot-script cross-check** — every command in `.script` is verified
  against the binaries actually present in the image.
- **15 rules** (IFS001–IFS015): missing script binaries, loader symlink,
  QNX 7.x→8.0 renames, duplicates, missing host files, permissions,
  setuid, debug services, console wait, missing sections, unknown or
  split attributes, size budget, syntax.
- **`--fix` mode** — writes a corrected buildfile (loader rename,
  `io-pkt*`→`io-sock`, permission tightening, `waitfor` insertion) and
  lists what still needs a human.
- **CI-friendly** — `--json` output, `--strict`, exit codes
  (0 clean · 1 findings · 2 usage/IO error), score + letter grade.
- **Zero dependencies** — Python 3.9+ standard library only; runs on
  Linux, macOS and Windows hosts. No QNX SDP install required to analyze.

## Usage

```console
# Analyze a buildfile
python3 ifs_doctor.py check image.build

# Also verify host files exist (resolved relative to the buildfile)
python3 ifs_doctor.py check image.build --check-host
python3 ifs_doctor.py check image.build --root ~/qnx/qnx800/target/qnx

# Enforce a flash-partition budget, JSON for CI, fail on warnings
python3 ifs_doctor.py check image.build --budget 8388608 --json --strict

# Write a corrected buildfile
python3 ifs_doctor.py fix image.build -o image-fixed.build

# Why does a rule exist?
python3 ifs_doctor.py explain IFS001
```

## QNX 8.0 connection

- **Target:** QNX Neutrino RTOS 8.0 (QNX SDP 8.0 / QNX Everywhere),
  x86_64 (QEMU) and aarch64le (Raspberry Pi 5 / QEMU virt) images.
- **Toolchain it supports:** `mkifs` buildfiles from SDP 8.0; the rules
  encode 8.0 specifics — 64-bit-only loader (`ldqnx-64.so.2`),
  `io-sock` replacing `io-pkt*`, `procnto-smp-instr`.
- **Evidence in this repo:** `examples/qemu-x86_64-broken.build` is a
  realistic 7.1→8.0 migration buildfile; the tool's output names the
  exact QNX 8.0 replacements. `examples/qemu-x86_64-clean.build` scores
  100/100 (A).

## Build & run instructions

Host tool — nothing to compile.

```console
git clone https://github.com/fahrezigalib-hue/ifs-doctor
cd ifs-doctor
python3 ifs_doctor.py check examples/qemu-x86_64-broken.build   # exit 1
python3 ifs_doctor.py check examples/qemu-x86_64-clean.build    # exit 0
python3 ifs_doctor.py fix   examples/qemu-x86_64-broken.build
python3 -m unittest discover tests -v                           # 22 tests
```

- **QNX version:** SDP 8.0 buildfiles (also parses 7.x buildfiles to flag
  migration problems).
- **Target:** QEMU x86_64 / aarch64le boot images; analysis runs on any
  Linux/macOS/Windows host with Python 3.9+.
- **Toolchain:** Python 3 standard library only.

## Tests

22 unit tests cover the parser (inline files, sticky attributes, unknown
and split attributes), every rule, `--fix` round-trips, and the CLI
(exit codes, JSON, explain). All passing.

## License

MIT — see [LICENSE](LICENSE).
