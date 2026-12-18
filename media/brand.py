"""ZK-Guardian brand: logo mark, wordmark, and exports (SVG + PNG).

The mark: a shield holding five guardian nodes. Three are lit and wired to a
central keyhole -- "any 3 of 5 unlock it". Drawn with cairo so the same code
renders every size, the SVG files, and the explainer video.
"""
import math
import os

import cairocffi as cairo

NAVY = (0.043, 0.071, 0.125)       # #0B1220
NAVY_2 = (0.086, 0.129, 0.212)     # #162136
CYAN = (0.220, 0.741, 0.973)       # #38BDF8
WHITE = (0.973, 0.980, 0.988)      # #F8FAFC
SLATE = (0.392, 0.455, 0.545)      # #64748B
MINT = (0.204, 0.827, 0.600)       # #34D399

PALETTES = {
    "dark": {"shield": CYAN, "lit": CYAN, "dim": SLATE, "key": WHITE, "wire": CYAN, "word": WHITE, "zk": CYAN},
    "light": {"shield": NAVY, "lit": (0.008, 0.518, 0.780), "dim": (0.580, 0.639, 0.722), "key": NAVY,
              "wire": (0.008, 0.518, 0.780), "word": NAVY, "zk": (0.008, 0.518, 0.780)},
    "mono": {"shield": WHITE, "lit": WHITE, "dim": (0.55, 0.6, 0.65), "key": WHITE, "wire": WHITE, "word": WHITE,
             "zk": WHITE},
}


def shield_path(cr, cx, cy, s):
    """Shield outline in a box of size s centred at (cx, cy)."""
    w, h = 0.78 * s, 0.92 * s
    x0, y0 = cx - w / 2, cy - h / 2
    cr.new_path()
    cr.move_to(cx, y0)
    cr.curve_to(cx + w * 0.22, y0 + h * 0.08, cx + w * 0.38, y0 + h * 0.10, x0 + w, y0 + h * 0.12)
    cr.curve_to(x0 + w, y0 + h * 0.50, x0 + w * 0.86, y0 + h * 0.80, cx, y0 + h)
    cr.curve_to(x0 + w * 0.14, y0 + h * 0.80, x0, y0 + h * 0.50, x0, y0 + h * 0.12)
    cr.curve_to(cx - w * 0.38, y0 + h * 0.10, cx - w * 0.22, y0 + h * 0.08, cx, y0)
    cr.close_path()


def node_positions(cx, cy, s):
    r = 0.25 * s
    ccy = cy - 0.005 * s
    return [(cx + r * math.cos(math.radians(-90 + 72 * k)), ccy + r * math.sin(math.radians(-90 + 72 * k)))
            for k in range(5)]


LIT = (0, 2, 3)  # top + the two lower nodes: symmetric "3 of 5"


def keyhole(cr, cx, cy, s, rgb):
    r = 0.052 * s
    kcy = cy - 0.01 * s
    cr.new_path()
    cr.arc(cx, kcy, r, 0, 2 * math.pi)
    cr.set_source_rgb(*rgb)
    cr.fill()
    cr.move_to(cx - r * 0.55, kcy + r * 0.5)
    cr.line_to(cx + r * 0.55, kcy + r * 0.5)
    cr.line_to(cx + r * 0.85, kcy + r * 2.3)
    cr.line_to(cx - r * 0.85, kcy + r * 2.3)
    cr.close_path()
    cr.fill()


def draw_mark(cr, cx, cy, s, pal="dark", lit=LIT, progress=1.0, shield_progress=1.0):
    """progress animates wires/nodes (0..1); shield_progress fades the outline in."""
    p = PALETTES[pal] if isinstance(pal, str) else pal
    cr.save()
    # shield
    shield_path(cr, cx, cy, s)
    cr.set_line_width(0.058 * s)
    cr.set_line_join(cairo.LINE_JOIN_ROUND)
    cr.set_source_rgba(*p["shield"], shield_progress)
    cr.stroke()
    pts = node_positions(cx, cy, s)
    kx, ky = cx, cy + 0.02 * s
    # wires from lit nodes to the keyhole
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.set_line_width(0.026 * s)
    for i in lit:
        x, y = pts[i]
        t = max(0.0, min(1.0, progress))
        ex = x + (kx - x) * 0.72 * t
        ey = y + (ky - y) * 0.72 * t
        cr.move_to(x, y)
        cr.line_to(ex, ey)
        cr.set_source_rgba(*p["wire"], 0.9)
        cr.stroke()
    # nodes
    nr = 0.052 * s
    for i, (x, y) in enumerate(pts):
        cr.new_path()
        cr.arc(x, y, nr, 0, 2 * math.pi)
        if i in lit:
            cr.set_source_rgb(*p["lit"])
            cr.fill()
        else:
            cr.set_line_width(0.022 * s)
            cr.set_source_rgb(*p["dim"])
            cr.stroke()
    keyhole(cr, kx, ky, s, p["key"])
    cr.restore()


def wordmark(cr, x, baseline, size, pal="dark", align="left"):
    p = PALETTES[pal]
    cr.select_font_face("Inter ExtraBold", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
    cr.set_font_size(size)
    a, b = "ZK", "-Guardian"
    wa = cr.text_extents(a)[4]
    wb = cr.text_extents(b)[4]
    if align == "center":
        x = x - (wa + wb) / 2
    cr.move_to(x, baseline)
    cr.set_source_rgb(*p["zk"])
    cr.show_text(a)
    cr.move_to(x + wa, baseline)
    cr.set_source_rgb(*p["word"])
    cr.show_text(b)
    return wa + wb


def rounded_rect(cr, x, y, w, h, r):
    cr.new_path()
    cr.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    cr.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    cr.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    cr.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    cr.close_path()


# ---------------------------------------------------------------------------- exports
def _surface(kind, path, w, h):
    if kind == "svg":
        return cairo.SVGSurface(path, w, h)
    return cairo.ImageSurface(cairo.FORMAT_ARGB32, w, h)


def export(out):
    os.makedirs(out, exist_ok=True)

    def make(name, w, h, painter, kinds=("svg", "png")):
        for kind in kinds:
            path = os.path.join(out, f"{name}.{kind}")
            surf = _surface(kind, path, w, h)
            cr = cairo.Context(surf)
            painter(cr, w, h)
            if kind == "png":
                surf.write_to_png(path)
            surf.finish()

    # 1. Mark alone, transparent background
    for pal in ("dark", "light", "mono"):
        make(f"mark_{pal}", 1024, 1024, lambda cr, w, h, p=pal: draw_mark(cr, w / 2, h / 2, 0.86 * w, p))

    # 2. App / profile icon (filled navy square, safe for circular crops)
    def icon(cr, w, h):
        rounded_rect(cr, 0, 0, w, h, 0.22 * w)
        cr.set_source_rgb(*NAVY)
        cr.fill()
        draw_mark(cr, w / 2, h / 2, 0.66 * w, "dark")
    make("app_icon", 1024, 1024, icon)

    def avatar(cr, w, h):
        cr.set_source_rgb(*NAVY)
        cr.paint()
        draw_mark(cr, w / 2, h / 2, 0.60 * w, "dark")
    make("profile_picture_1080", 1080, 1080, avatar, kinds=("png",))

    # 3. Horizontal lockups
    def lockup(pal, bg):
        def paint(cr, w, h):
            if bg is not None:
                cr.set_source_rgb(*bg)
                cr.paint()
            ms = 0.80 * h                      # mark box size
            mark_w = 0.78 * ms
            gap = 0.10 * h
            fs = 0.42 * h
            cr.select_font_face("Inter ExtraBold", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
            cr.set_font_size(fs)
            text_w = cr.text_extents("ZK-Guardian")[4]
            x0 = (w - (mark_w + gap + text_w)) / 2
            draw_mark(cr, x0 + mark_w / 2, h / 2, ms, pal)
            wordmark(cr, x0 + mark_w + gap, h / 2 + 0.36 * fs, fs, pal)
        return paint
    make("logo_horizontal_on_dark", 2400, 600, lockup("dark", NAVY))
    make("logo_horizontal_on_light", 2400, 600, lockup("light", WHITE))
    make("logo_horizontal_transparent_dark_text", 2400, 600, lockup("light", None))
    make("logo_horizontal_transparent_light_text", 2400, 600, lockup("dark", None))

    # 4. Stacked lockup
    def stacked(cr, w, h):
        cr.set_source_rgb(*NAVY)
        cr.paint()
        draw_mark(cr, w / 2, 0.40 * h, 0.52 * h, "dark")
        wordmark(cr, w / 2, 0.86 * h, 0.12 * h, "dark", align="center")
    make("logo_stacked_on_dark", 1600, 1600, stacked)

    # 5. Small favicons
    for px in (32, 64, 180, 512):
        surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, px, px)
        cr = cairo.Context(surf)
        icon(cr, px, px)
        surf.write_to_png(os.path.join(out, f"favicon_{px}.png"))

    # 6. Social banner (X / LinkedIn / YouTube 16:9-ish)
    def banner(cr, w, h):
        cr.set_source_rgb(*NAVY)
        cr.paint()
        draw_mark(cr, 0.14 * w, h / 2, 0.66 * h, "dark")
        wordmark(cr, 0.27 * w, 0.50 * h, 0.17 * h, "dark")
        cr.select_font_face("Inter", cairo.FONT_SLANT_NORMAL, cairo.FONT_WEIGHT_NORMAL)
        cr.set_font_size(0.065 * h)
        cr.set_source_rgb(0.78, 0.82, 0.87)
        cr.move_to(0.27 * w, 0.66 * h)
        cr.show_text("Private, server-less recovery for any crypto wallet")
    make("social_banner_1500x500", 1500, 500, banner, kinds=("png",))


if __name__ == "__main__":
    import sys
    export(sys.argv[1] if len(sys.argv) > 1 else "out")
