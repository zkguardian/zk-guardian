#!/usr/bin/env python3
"""Render a captured zkg_cli run (ANSI text) into a terminal-style MP4.

Usage: python3 render.py run.ansi out.mp4 "zkg_cli --auto --guardians 2,4,5"
Each ACT starts on a clean screen, lines appear at a natural pace, and a plain-
English caption explains each act. Frames are written only when the screen
changes; ffmpeg's concat demuxer holds each one for its duration.
"""
import os
import re
import subprocess
import sys

import cairocffi as cairo

W, H = 1920, 1080
FONT = "DejaVu Sans Mono"
FS = 26
LH = 38
PAD_X = 56
TOP = 112
BG = (0.051, 0.067, 0.090)
FG = (0.86, 0.88, 0.90)
DIMC = (0.50, 0.54, 0.58)
COLORS = {"31": (0.97, 0.38, 0.38), "32": (0.33, 0.85, 0.47), "33": (0.95, 0.77, 0.30), "36": (0.35, 0.78, 0.95)}

CAPTIONS = {
    0: "A real run of the ZK-Guardian simulator. Everything is local and simulated: no real wallet is touched.",
    1: "One throwaway 24-word wallet holds test coins on Bitcoin, Ethereum and Solana. The phrase is never shown.",
    2: "The owner is enrolled. Guardians receive only a public commitment, never personal data.",
    3: "The secret is split into 5 encrypted shards, one per independent guardian. Any 3 can recover it.",
    4: "The phone is lost. The secret is gone from every device, but the funds are still on all three chains.",
    5: "On a new device, the owner proves who they are with a zero-knowledge proof. Three guardians verify it.",
    6: "The 24 words are rebuilt, checked, used to sign on all three chains, and wiped before anything is sent.",
    7: "Now the attacks: replays, impostors, forged proofs, a man-in-the-middle, collusion, mainnet. All blocked.",
    8: "One recovery, three chains, 3 of 5 guardians. No server, and no secret ever revealed.",
}

ANSI = re.compile(r"\033\[([0-9;]*)m")


def parse(line):
    """Return [(text, color, bold, dim)] segments."""
    segs, color, bold, dim, pos = [], None, False, False, 0
    for m in ANSI.finditer(line):
        if m.start() > pos:
            segs.append((line[pos:m.start()], color, bold, dim))
        for code in (m.group(1) or "0").split(";"):
            if code in ("0", ""):
                color, bold, dim = None, False, False
            elif code == "1":
                bold = True
            elif code == "2":
                dim = True
            elif code in COLORS:
                color = code
        pos = m.end()
    if pos < len(line):
        segs.append((line[pos:], color, bold, dim))
    return segs


def plain(line):
    return ANSI.sub("", line)


class Renderer:
    def __init__(self, outdir):
        self.outdir = outdir
        self.frames = []  # (path, seconds)
        self.n = 0

    def _ctx(self):
        surf = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H)
        cr = cairo.Context(surf)
        cr.set_source_rgb(*BG)
        cr.paint()
        return surf, cr

    def _chrome(self, cr, title="zkg_cli  |  ZK-Guardian recovery simulator"):
        cr.set_source_rgb(0.086, 0.106, 0.133)
        cr.rectangle(0, 0, W, 60)
        cr.fill()
        for i, col in enumerate([(0.93, 0.37, 0.36), (0.96, 0.75, 0.31), (0.38, 0.79, 0.34)]):
            cr.set_source_rgb(*col)
            cr.arc(36 + i * 30, 30, 9, 0, 6.2832)
            cr.fill()
        cr.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        cr.set_font_size(20)
        cr.set_source_rgb(*DIMC)
        ext = cr.text_extents(title)
        cr.move_to((W - ext[2]) / 2, 37)
        cr.show_text(title)

    def _caption(self, cr, text, act):
        if not text:
            return
        cr.set_source_rgb(0.086, 0.106, 0.133)
        cr.rectangle(0, H - 104, W, 104)
        cr.fill()
        cr.set_source_rgb(0.35, 0.78, 0.95)
        cr.rectangle(0, H - 104, 8, 104)
        cr.fill()
        cr.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
        cr.set_font_size(19)
        label = "OVERVIEW" if act == 0 else ("SUMMARY" if act == 8 else f"ACT {act} OF 7")
        cr.move_to(PAD_X, H - 64)
        cr.show_text(label)
        cr.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        cr.set_font_size(27)
        cr.set_source_rgb(0.93, 0.94, 0.95)
        cr.move_to(PAD_X, H - 28)
        cr.show_text(text)

    def _lines(self, cr, lines):
        for row, line in enumerate(lines):
            x = PAD_X
            y = TOP + row * LH
            for text, color, bold, dim in parse(line):
                weight = cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL
                cr.select_font_face(FONT, cairo.FONT_SLANT_NORMAL, weight)
                cr.set_font_size(FS)
                rgb = COLORS[color] if color else (DIMC if dim else FG)
                cr.set_source_rgb(*rgb)
                cr.move_to(x, y)
                cr.show_text(text)
                x += cr.text_extents(text)[4]

    def emit(self, surf, seconds):
        path = os.path.join(self.outdir, f"f{self.n:05d}.png")
        surf.write_to_png(path)
        self.frames.append((path, seconds))
        self.n += 1

    def screen(self, lines, caption, act, seconds, cursor=False):
        surf, cr = self._ctx()
        self._chrome(cr)
        self._lines(cr, lines)
        if cursor:
            cr.set_source_rgb(*FG)
            cr.select_font_face(FONT)
            cr.set_font_size(FS)
            last = plain(lines[-1]) if lines else ""
            cw = cr.text_extents("M")[4]
            cr.rectangle(PAD_X + cw * len(last), TOP + (len(lines) - 1) * LH - FS + 4, cw * 0.6, FS)
            cr.fill()
        self._caption(cr, caption, act)
        self.emit(surf, seconds)

    def card(self, title, subtitle, lines, seconds):
        surf, cr = self._ctx()
        cr.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_BOLD)
        cr.set_font_size(96)
        cr.set_source_rgb(0.35, 0.78, 0.95)
        e = cr.text_extents(title)
        cr.move_to((W - e[2]) / 2, 400)
        cr.show_text(title)
        cr.select_font_face("DejaVu Sans", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        cr.set_font_size(38)
        cr.set_source_rgb(0.93, 0.94, 0.95)
        e = cr.text_extents(subtitle)
        cr.move_to((W - e[2]) / 2, 480)
        cr.show_text(subtitle)
        cr.set_font_size(28)
        for i, (text, color) in enumerate(lines):
            cr.set_source_rgb(*color)
            e = cr.text_extents(text)
            cr.move_to((W - e[2]) / 2, 590 + i * 50)
            cr.show_text(text)
        self.emit(surf, seconds)


def line_delay(p):
    s = p.strip()
    if not s:
        return 0.10
    if s.startswith("-->"):
        return 0.55 if "BLOCKED" in s else 0.45
    if s.startswith("[ OK ]") or s.startswith("[FAIL]"):
        return 0.55
    if s.startswith("guardian-") and "LISTENING" in s:
        return 0.30
    return 0.22


def main():
    src, out, command = sys.argv[1], sys.argv[2], sys.argv[3]
    raw = open(src, encoding="utf-8").read().splitlines()

    # Group into sections: 0 = intro, 1..7 = acts, 8 = summary.
    sections, current, act = {0: []}, 0, 0
    for line in raw:
        p = plain(line)
        if p.startswith("=== ACT "):
            act = int(p.split()[2].rstrip(":"))
            sections[act] = []
        elif p.startswith("=== SUMMARY"):
            act = 8
            sections[act] = []
        sections[act].append(line)

    outdir = os.path.join(os.path.dirname(os.path.abspath(out)), "frames")
    os.makedirs(outdir, exist_ok=True)
    for f in os.listdir(outdir):
        os.remove(os.path.join(outdir, f))
    r = Renderer(outdir)

    green, dim, white = (0.33, 0.85, 0.47), DIMC, (0.86, 0.88, 0.90)
    r.card("ZK-Guardian", "Private, server-less recovery for any crypto wallet",
           [("3-of-5 threshold guardians  +  zero-knowledge proof of the owner", white),
            ("Bitcoin  |  Ethereum  |  Solana  from one 24-word secret", white),
            ("Live run of the zkg_cli simulator  |  local test keys only", dim)], 3.5)

    # Typed command on the intro screen.
    prompt = "\033[32m$\033[0m "
    for i in range(0, len(command) + 1, 2):
        r.screen([prompt + command[:i]], CAPTIONS[0], 0, 0.045, cursor=True)
    r.screen([prompt + command], CAPTIONS[0], 0, 0.5, cursor=True)

    for key in sorted(sections):
        lines = sections[key]
        while lines and not plain(lines[0]).strip():
            lines = lines[1:]
        while lines and not plain(lines[-1]).strip():
            lines = lines[:-1]
        shown = [prompt + command, ""] if key == 0 else []
        for line in lines:
            shown.append(line)
            r.screen(shown, CAPTIONS[key], key, line_delay(plain(line)))
        r.screen(shown, CAPTIONS[key], key, {0: 2.5, 3: 3.0, 5: 3.5, 6: 3.5, 7: 4.0, 8: 3.0}.get(key, 2.5))

    r.card("8 of 8 attacks blocked", "Bitcoin, Ethereum and Solana recovered from 3 of 5 guardians",
           [("Replay  |  spent nullifier  |  impostor  |  man-in-the-middle", white),
            ("forged proof  |  stale proof  |  2-shard collusion  |  mainnet", white),
            ("212 automated checks, including a live Bitcoin Core regtest spend", green),
            ("C++20  |  libsodium  |  libsecp256k1", dim)], 5.5)

    concat = os.path.join(outdir, "list.txt")
    with open(concat, "w") as fh:
        for path, secs in r.frames:
            fh.write(f"file '{path}'\nduration {secs:.3f}\n")
        fh.write(f"file '{r.frames[-1][0]}'\n")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", concat,
                    "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "veryfast", "-crf", "20",
                    "-movflags", "+faststart", out], check=True)
    total = sum(s for _, s in r.frames)
    print(f"{len(r.frames)} unique frames, {total:.1f} s -> {out}")


if __name__ == "__main__":
    main()
