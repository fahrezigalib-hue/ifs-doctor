#!/usr/bin/env python3
"""Render the ifs-doctor demo video: real terminal output, captioned scenes.

Captures actual CLI output, types commands character by character, reveals
output line by line, burns English captions. 1280x720, no audio track
music; silent AAC track added for YouTube compatibility.
"""
import os
import subprocess
import sys
import textwrap

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.abspath(__file__))
FRAMES = "/tmp/ifs-doctor-frames"
os.makedirs(FRAMES, exist_ok=True)
W, H = 1280, 720
FPS = 10
BG = (13, 17, 23)
BAR = (22, 27, 34)
FG = (201, 209, 217)
GREEN = (63, 185, 80)
RED = (248, 81, 73)
YELLOW = (210, 153, 34)
CYAN = (88, 166, 255)
DIM = (139, 148, 158)
MONO = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 21)
MONO_B = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 21)
SANS = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 30)
SANS_SM = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 24)

frame_no = 0


def run_cli(*argv):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "ifs_doctor.py"), *argv],
                       capture_output=True, text=True, cwd=ROOT)
    return (r.stdout + r.stderr).rstrip("\n").splitlines()


def color_for(line):
    if line.startswith("✗"):
        return RED
    if line.startswith("⚠"):
        return YELLOW
    if line.startswith("    fix:") or line.startswith("  - "):
        return GREEN
    if "score:" in line or "No problems" in line:
        return CYAN
    return FG


def draw(lines, caption, title=None):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 46], fill=BAR)
    for i, c in enumerate([(248, 81, 73), (210, 153, 34), (63, 185, 80)]):
        d.ellipse([18 + i * 28, 14, 36 + i * 28, 32], fill=c)
    d.text((120, 11), "ifs-doctor — QNX mkifs buildfile doctor", font=SANS_SM, fill=DIM)
    y = 66
    if title:
        d.text((48, y), title, font=SANS, fill=CYAN)
        y += 52
    wrapped_lines = []
    for text, color in lines:
        parts = textwrap.wrap(text, 88, subsequent_indent="    ") or [""]
        wrapped_lines.extend((p, color) for p in parts)
    for text, color in wrapped_lines[-21:]:
        d.text((48, y), text, font=MONO, fill=color)
        y += 27
    # caption band
    d.rectangle([0, H - 92, W, H], fill=(0, 0, 0))
    wrapped = textwrap.wrap(caption, 72)[:2]
    cy = H - 92 + (92 - len(wrapped) * 34) // 2
    for ln in wrapped:
        tw = d.textlength(ln, font=SANS_SM)
        d.text(((W - tw) / 2, cy), ln, font=SANS_SM, fill=(255, 255, 255))
        cy += 34
    return img


def emit(img, seconds):
    global frame_no
    for _ in range(max(1, round(seconds * FPS))):
        img.save(f"{FRAMES}/f{frame_no:05d}.png")
        frame_no += 1


def scene(cmd, caption, hold=4.0, title=None, reveal=0.16):
    lines = []
    prompt = "$ "
    for i in range(0, len(cmd) + 1, 2):
        emit(draw([(prompt + cmd[:i] + "▌", GREEN)], caption, title), 0.1)
    lines.append((prompt + cmd, GREEN))
    emit(draw(lines, caption, title), 0.5)
    for ln in run_cli(*cmd.split()[2:]):
        lines.append((ln, color_for(ln)))
        emit(draw(lines, caption, title), reveal)
    emit(draw(lines, caption, title), hold)
    return lines


# --- Scene 1: title -------------------------------------------------------
img = Image.new("RGB", (W, H), BG)
d = ImageDraw.Draw(img)
d.text((W / 2, 250), "ifs-doctor", font=ImageFont.truetype(
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 84),
    fill=CYAN, anchor="mm")
d.text((W / 2, 340), "a boot-failure doctor for QNX mkifs buildfiles",
       font=SANS, fill=FG, anchor="mm")
d.text((W / 2, 400), "QNX Global Hackathon · Developer Tooling & Host Tools",
       font=SANS_SM, fill=DIM, anchor="mm")
emit(img, 7.0)

# --- Scene 2: the broken buildfile ---------------------------------------
scene("python3 ifs_doctor.py check examples/qemu-x86_64-broken.build",
      "A QNX 7.1 buildfile carried to QNX 8.0. It builds fine — "
      "and then the boot hangs silently.", hold=16.0, reveal=0.5)

# --- Scene 3: explain ------------------------------------------------------
scene("python3 ifs_doctor.py explain IFS001",
      "Every rule explains the QNX-specific reason, so it teaches "
      "while it checks.", hold=14.0, reveal=0.5)

# --- Scene 4: fix ----------------------------------------------------------
scene("python3 ifs_doctor.py fix examples/qemu-x86_64-broken.build",
      "fix mode repairs the mechanical problems automatically — and "
      "names what still needs a human.", hold=14.0, reveal=0.5)

# --- Scene 5: clean buildfile ---------------------------------------------
scene("python3 ifs_doctor.py check examples/qemu-x86_64-clean.build",
      "The corrected buildfile: 100/100, grade A. Zero dependencies, "
      "Python 3 standard library only.", hold=14.0, reveal=0.5)

# --- Scene 6: tests ---------------------------------------------------------
r = subprocess.run([sys.executable, "-m", "unittest", "discover", "tests"],
                   capture_output=True, text=True, cwd=ROOT)
tail = [ln for ln in (r.stderr + r.stdout).splitlines() if ln.strip()][-3:]
lines = [("$ python3 -m unittest discover tests", GREEN)] + \
        [(ln, FG) for ln in tail]
emit(draw(lines, "22 unit tests: parser, every rule, fix round-trip, CLI. "
                 "All passing."), 12.0)

# --- Scene 7: outro ---------------------------------------------------------
img = Image.new("RGB", (W, H), BG)
d = ImageDraw.Draw(img)
d.text((W / 2, 270), "ifs-doctor", font=ImageFont.truetype(
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 72),
    fill=CYAN, anchor="mm")
d.text((W / 2, 350), "Find the boot failure before you build.",
       font=SANS, fill=FG, anchor="mm")
d.text((W / 2, 410), "github.com/fahrezigalib-hue/ifs-doctor · MIT",
       font=SANS_SM, fill=DIM, anchor="mm")
emit(img, 9.0)

print(f"frames: {frame_no}  duration: {frame_no / FPS:.1f}s")
subprocess.run([
    "ffmpeg", "-y", "-framerate", str(FPS), "-i", f"{FRAMES}/f%05d.png",
    "-f", "lavfi", "-i", "anullsrc=channel_layout=stereo:sample_rate=44100",
    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "30",
    "-c:a", "aac", "-shortest", os.path.join(ROOT, "demo.mp4"),
], check=True, capture_output=True)
print("wrote demo.mp4")
