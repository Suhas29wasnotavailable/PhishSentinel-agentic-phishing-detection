"""Render docs/figures/demo.gif: a terminal session built from the CLI's real output.

Each command is actually run when the GIF is built, so the recording cannot drift from the code.
Run from the repo root: ``python docs/make_demo_gif.py`` (needs Pillow).
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "figures" / "demo.gif"
COLS, ROWS = 104, 26
FONT_SIZE = 15
BG, FG, DIM = (13, 17, 23), (201, 209, 217), (125, 133, 144)
GREEN, RED, YELLOW, CYAN = (63, 185, 80), (248, 81, 73), (210, 153, 34), (88, 166, 255)

SESSION = [
    ("phishsentinel examples/", [sys.executable, "-m", "phishsentinel", "examples/"]),
    ("phishsentinel examples/suspicious_prompt_injection.eml",
     [sys.executable, "-m", "phishsentinel", "examples/suspicious_prompt_injection.eml"]),
    ("pytest tests/redteam -q", [sys.executable, "-m", "pytest", "tests/redteam", "-q", "-p", "no:cacheprovider"]),
]


def font():
    for path in ("/System/Library/Fonts/SFNSMono.ttf", "/System/Library/Fonts/Menlo.ttc",
                 "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"):
        try:
            return ImageFont.truetype(path, FONT_SIZE)
        except OSError:
            continue
    return ImageFont.load_default()


def run(cmd) -> list[str]:
    out = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True).stdout
    lines = out.rstrip("\n").splitlines()
    if "pytest" in cmd:  # keep the scorecard, not the progress dots
        start = next(i for i, ln in enumerate(lines) if "red-team scorecard" in ln)
        lines = [ln.strip("= ").join(["── ", " ──"]) if i == start else ln for i, ln in enumerate(lines)][start:]
    return [ln if len(ln) <= COLS else ln[: COLS - 1] + "…" for ln in lines]


def colour(line: str):
    if line.startswith("$ "):
        return GREEN
    if line.startswith(("MITRE", "Hidden")):
        return CYAN
    if line.startswith(("1.00", "0.99")) or "Injection" in line:
        return RED
    if line.startswith(("0.15", "0.08")):
        return GREEN
    if "TOTAL" in line or "──" in line or line.startswith("Rule-engine"):
        return YELLOW
    if "passed" in line:
        return GREEN
    return FG


def main() -> None:
    f = font()
    cw = f.getbbox("M")[2]
    lh = int(FONT_SIZE * 1.45)
    width, height = COLS * cw + 40, ROWS * lh + 56

    frames, durations = [], []
    screen: list[str] = []

    def snap(ms: int, cursor: bool = False):
        img = Image.new("RGB", (width, height), BG)
        d = ImageDraw.Draw(img)
        for i, c in enumerate((RED, YELLOW, GREEN)):
            d.ellipse((16 + i * 20, 14, 28 + i * 20, 26), fill=c)
        d.text((width // 2 - 60, 12), "phishsentinel", font=f, fill=DIM)
        view = screen[-ROWS:]
        for i, line in enumerate(view):
            d.text((20, 44 + i * lh), line, font=f, fill=colour(line))
        if cursor:
            last = view[-1] if view else ""
            x = 20 + len(last) * cw
            y = 44 + (len(view) - 1) * lh
            d.rectangle((x, y + 2, x + cw - 2, y + lh - 4), fill=FG)
        frames.append(img.convert("P", palette=Image.ADAPTIVE, colors=32))
        durations.append(ms)

    for typed, cmd in SESSION:
        screen.append("$ ")
        snap(500, cursor=True)
        for k in range(0, len(typed), 3):
            screen[-1] = "$ " + typed[: k + 3]
            snap(45, cursor=True)
        snap(300)
        for line in run(cmd):
            screen.append(line)
            snap(70)
        screen.append("")
        snap(2600)
    durations[-1] = 4500

    OUT.parent.mkdir(parents=True, exist_ok=True)
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=durations, loop=0, optimize=True)
    print(f"{OUT.relative_to(ROOT)}: {len(frames)} frames, {OUT.stat().st_size / 1024:.0f} KB")


if __name__ == "__main__":
    main()
