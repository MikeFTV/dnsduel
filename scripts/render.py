#!/usr/bin/env python3
"""Render a captured terminal run (ANSI text) as docs/capture.png and docs/demo.gif.

Usage: python scripts/render.py docs/capture.ansi "dnsduel" docs/
Needs Pillow. Not part of the installed package.
"""

import re
import sys

from PIL import Image, ImageDraw, ImageFont

FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SIZE = 18
PAD = 20
BG = (24, 26, 31)
FG = (216, 220, 228)
COLORS = {"31": (240, 98, 98), "32": (110, 215, 120), "33": (235, 190, 80)}
SGR = re.compile(r"\x1b\[([0-9;]*)m")


def parse(text):
    """Return a list of lines, each a list of (char, color, bold)."""
    lines = []
    for raw in text.rstrip("\n").split("\n"):
        color, bold, cells, pos = FG, False, [], 0
        for m in SGR.finditer(raw):
            cells += [(c, color, bold) for c in raw[pos:m.start()]]
            pos = m.end()
            for code in (m.group(1) or "0").split(";"):
                if code in ("0", ""):
                    color, bold = FG, False
                elif code == "1":
                    bold = True
                elif code in COLORS:
                    color = COLORS[code]
        cells += [(c, color, bold) for c in raw[pos:]]
        lines.append(cells)
    return lines


class Canvas:
    def __init__(self, cols, rows):
        self.font = ImageFont.truetype(FONT, SIZE)
        self.bold = ImageFont.truetype(FONT_BOLD, SIZE)
        self.cw = round(self.font.getlength("M"))
        self.ch = SIZE + 8
        self.size = (cols * self.cw + 2 * PAD, rows * self.ch + 2 * PAD)

    def frame(self, lines):
        img = Image.new("RGB", self.size, BG)
        d = ImageDraw.Draw(img)
        for y, cells in enumerate(lines):
            for x, (c, color, bold) in enumerate(cells):
                d.text((PAD + x * self.cw, PAD + y * self.ch), c, fill=color,
                       font=self.bold if bold else self.font)
        return img


def main(ansi_path, command, outdir):
    out = parse(open(ansi_path, encoding="utf-8").read())
    prompt = [("$", (110, 215, 120), True), (" ", FG, False)]
    typed = [(c, FG, False) for c in command]
    full = [prompt + typed] + out
    cols = max(len(line) for line in full) + 1
    canvas = Canvas(cols, len(full) + 1)
    canvas.frame(full).save(outdir.rstrip("/") + "/capture.png", optimize=True)

    frames, times = [], []

    def add(lines, ms):
        frames.append(canvas.frame(lines))
        times.append(ms)

    for n in range(len(typed) + 1):
        add([prompt + typed[:n] + [("█", FG, False)]], 140)
    add([prompt + typed], 500)
    shown = [prompt + typed]
    for line in out:
        shown = shown + [line]
        add(shown, 130 if line else 400)
    times[-1] = 4000
    frames[0].save(outdir.rstrip("/") + "/demo.gif", save_all=True, append_images=frames[1:],
                   duration=times, loop=0, optimize=True)


if __name__ == "__main__":
    main(*sys.argv[1:4])
