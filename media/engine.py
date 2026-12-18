"""ZK-Guardian video engine: reusable, text-driven scene templates.

Every scene is a template filled from videos.json. Text supports inline color
markup: "Your crypto is {red:gone.}"  ->  colors: cyan, mint, red, white, muted, soft.
Frames are drawn with cairo at 1080x1920 (9:16) and 30 fps.
"""
import math
import re

import cairocffi as cairo

from brand import CYAN, MINT, NAVY, NAVY_2, SLATE, WHITE, draw_mark, rounded_rect

W, H, FPS = 1080, 1920, 30
RED = (0.973, 0.443, 0.443)
SOFT = (0.78, 0.82, 0.87)
MUTED = (0.55, 0.60, 0.67)
AMBER = (0.984, 0.749, 0.141)
X0, X1 = 90, 930          # safe text column (platform UI covers the right edge)
MONO = "DejaVu Sans Mono"
COLORS = {"cyan": CYAN, "mint": MINT, "red": RED, "white": WHITE, "muted": MUTED, "soft": SOFT, "amber": AMBER}
TOKEN = re.compile(r"\{(\w+):([^}]*)\}")


# ------------------------------------------------------------------ basics
def clamp(x, a=0.0, b=1.0):
    return max(a, min(b, x))


def ease(x):
    x = clamp(x)
    return 1 - (1 - x) ** 3


def seg(t, start, dur):
    return ease((t - start) / dur) if dur > 0 else float(t >= start)


def parse(markup, default=WHITE):
    parts, pos = [], 0
    for m in TOKEN.finditer(markup):
        if m.start() > pos:
            parts.append((markup[pos:m.start()], default))
        parts.append((m.group(2), COLORS.get(m.group(1), default)))
        pos = m.end()
    if pos < len(markup):
        parts.append((markup[pos:], default))
    return parts


def plain(markup):
    return TOKEN.sub(lambda m: m.group(2), markup)


def font(cr, size, weight="Bold"):
    fam = {"Bold": "Inter", "Extra": "Inter ExtraBold", "Regular": "Inter", "Semi": "Inter SemiBold",
           "Mono": MONO, "MonoBold": MONO}[weight]
    w = cairo.FONT_WEIGHT_BOLD if weight in ("Bold", "MonoBold") else cairo.FONT_WEIGHT_NORMAL
    cr.select_font_face(fam, cairo.FONT_SLANT_NORMAL, w)
    cr.set_font_size(size)


def adv(cr, s):
    return cr.text_extents(s)[4]


def text(cr, s, x, y, size, rgb=WHITE, alpha=1.0, weight="Bold", align="left"):
    font(cr, size, weight)
    a = adv(cr, s)
    if align == "center":
        x -= a / 2
    elif align == "right":
        x -= a
    cr.move_to(x, y)
    cr.set_source_rgba(*rgb, alpha)
    cr.show_text(s)
    return a


def rich(cr, markup, x, y, size, alpha=1.0, align="left", weight="Extra", default=WHITE):
    parts = parse(markup, default)
    font(cr, size, weight)
    total = sum(adv(cr, p) for p, _ in parts)
    if align == "center":
        x -= total / 2
    for p, rgb in parts:
        cr.move_to(x, y)
        cr.set_source_rgba(*rgb, alpha)
        cr.show_text(p)
        x += adv(cr, p)
    return total


def wrap(cr, s, size, maxw, weight="Regular"):
    font(cr, size, weight)
    lines, cur = [], ""
    for w_ in s.split():
        trial = (cur + " " + w_).strip()
        if adv(cr, trial) <= maxw:
            cur = trial
        else:
            if cur:
                lines.append(cur)
            cur = w_
    lines.append(cur)
    return lines


def para(cr, s, x, y, size, rgb=SOFT, alpha=1.0, weight="Regular", lh=1.32, align="left", maxw=X1 - X0):
    lines = wrap(cr, s, size, maxw, weight)
    for i, line in enumerate(lines):
        text(cr, line, x, y + i * size * lh, size, rgb, alpha, weight, align)
    return len(lines)


def fit_size(cr, markup, size, maxw, weight="Extra"):
    """Shrink a one-line headline until it fits the safe column."""
    font(cr, size, weight)
    while adv(cr, plain(markup)) > maxw and size > 30:
        size -= 2
        font(cr, size, weight)
    return size


def card(cr, x, y, w, h, alpha=1.0, edge=None, fill=None):
    rounded_rect(cr, x, y, w, h, 28)
    cr.set_source_rgba(*(fill or NAVY_2), 0.94 * alpha)
    cr.fill_preserve()
    cr.set_line_width(2.5)
    cr.set_source_rgba(*(edge or (0.25, 0.32, 0.43)), alpha)
    cr.stroke()


def circle(cr, x, y, r, rgb, alpha=1.0, fill=True, lw=6):
    cr.new_path()
    cr.arc(x, y, r, 0, 2 * math.pi)
    cr.set_source_rgba(*rgb, alpha)
    if fill:
        cr.fill()
    else:
        cr.set_line_width(lw)
        cr.stroke()


def check(cr, x, y, s, rgb, alpha=1.0):
    cr.set_line_width(s * 0.18)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    cr.move_to(x - s * 0.45, y)
    cr.line_to(x - s * 0.12, y + s * 0.33)
    cr.line_to(x + s * 0.5, y - s * 0.35)
    cr.set_source_rgba(*rgb, alpha)
    cr.stroke()


def cross(cr, x, y, s, rgb, alpha=1.0):
    cr.set_line_width(s * 0.18)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    for a, b in ((-1, -1), (1, -1)):
        cr.move_to(x + a * s * 0.4, y + b * s * 0.4)
        cr.line_to(x - a * s * 0.4, y - b * s * 0.4)
    cr.set_source_rgba(*rgb, alpha)
    cr.stroke()


def pill(cr, label, cx, cy, size, rgb, alpha=1.0, fill_alpha=0.16, weight="Semi"):
    font(cr, size, weight)
    w = adv(cr, label) + size * 1.6
    h = size * 1.9
    rounded_rect(cr, cx - w / 2, cy - h / 2, w, h, h / 2)
    cr.set_source_rgba(*rgb, fill_alpha * alpha)
    cr.fill_preserve()
    cr.set_line_width(3)
    cr.set_source_rgba(*rgb, alpha)
    cr.stroke()
    text(cr, label, cx, cy + size * 0.36, size, WHITE, alpha, weight, "center")
    return w


def person(cr, x, y, r, rgb, alpha=1.0):
    circle(cr, x, y, r, NAVY_2, alpha)
    circle(cr, x, y, r, rgb, alpha, fill=False, lw=6)
    circle(cr, x, y - r * 0.22, r * 0.24, rgb, alpha)
    cr.new_path()
    cr.arc(x, y + r * 0.47, r * 0.42, math.pi, 2 * math.pi)
    cr.set_source_rgba(*rgb, alpha)
    cr.fill()


def phone(cr, x, y, w, h, alpha=1.0):
    rounded_rect(cr, x, y, w, h, w * 0.16)
    cr.set_source_rgba(0.13, 0.17, 0.25, alpha)
    cr.fill_preserve()
    cr.set_line_width(5)
    cr.set_source_rgba(*SOFT, alpha)
    cr.stroke()
    rounded_rect(cr, x + w * 0.08, y + h * 0.07, w * 0.84, h * 0.86, w * 0.08)
    cr.set_source_rgba(*NAVY, alpha)
    cr.fill()


def padlock(cr, x, y, s, rgb, open_=0.0, alpha=1.0):
    """Padlock centred at (x, y); open_ (0..1) lifts and swings the shackle."""
    cr.save()
    rounded_rect(cr, x - s * 0.5, y - s * 0.1, s, s * 0.8, s * 0.12)
    cr.set_source_rgba(*rgb, alpha)
    cr.fill()
    circle(cr, x, y + s * 0.25, s * 0.09, NAVY, alpha)
    cr.rectangle(x - s * 0.035, y + s * 0.25, s * 0.07, s * 0.2)
    cr.fill()
    lift = s * 0.22 * open_
    cr.new_path()
    cr.set_line_width(s * 0.12)
    cr.set_line_cap(cairo.LINE_CAP_ROUND)
    left = x - s * 0.3
    right = x + s * 0.3
    cr.move_to(left, y - s * 0.1 - lift if open_ > 0 else y - s * 0.1)
    cr.line_to(left, y - s * 0.32 - lift)
    cr.arc(x, y - s * 0.32 - lift, s * 0.3, math.pi, 2 * math.pi)
    cr.line_to(right, y - s * 0.1 - lift * 2.2)
    cr.set_source_rgba(*rgb, alpha)
    cr.stroke()
    cr.restore()


def background(cr):
    g = cairo.LinearGradient(0, 0, 0, H)
    g.add_color_stop_rgb(0, *NAVY)
    g.add_color_stop_rgb(1, 0.027, 0.047, 0.090)
    cr.set_source(g)
    cr.paint()
    cr.set_source_rgba(1, 1, 1, 0.035)
    for y in range(60, H, 90):
        for x in range(60, W, 90):
            cr.arc(x, y, 2.2, 0, 2 * math.pi)
            cr.fill()


def brand_tag(cr, alpha=0.9):
    """Small logo + name in the top-left corner on every content scene."""
    draw_mark(cr, 118, 128, 70, "dark")
    rich(cr, "{cyan:ZK}-Guardian", 162, 142, 34, alpha * 0.9, weight="Extra")


def heading(cr, t, p, y0=330, size=76):
    """Optional kicker + 1-3 markup title lines."""
    a = seg(t, 0.0, 0.45)
    if p.get("kicker"):
        text(cr, p["kicker"].upper(), W / 2, y0 - 100, 30, CYAN, a, "Semi", "center")
    lines = p.get("title", [])
    if isinstance(lines, str):
        lines = [lines]
    for i, line in enumerate(lines):
        s = fit_size(cr, line, p.get("title_size", size), X1 - X0)
        rich(cr, line, W / 2, y0 + i * s * 1.22 + (1 - a) * 30, s, a, "center")
    return y0 + len(lines) * size * 1.22


def caption(cr, t, p, start, y=1560):
    if p.get("caption"):
        b = seg(t, start, 0.6)
        para(cr, p["caption"], W / 2, y, 40, SOFT, b, align="center")


# ------------------------------------------------------------------ templates
def statement(cr, t, p, dur):
    lines = p["lines"]
    size = p.get("size", 92)
    gap = p.get("gap", 0.8)
    n = len(lines)
    y0 = p.get("y", 960 - (n - 1) * size * 0.7)
    instant = p.get("instant", False)
    for i, line in enumerate(lines):
        a = 1.0 if instant else seg(t, 0.2 + i * gap, 0.5)
        s = fit_size(cr, line, size, X1 - X0)
        rich(cr, line, W / 2, y0 + i * size * 1.4 + (1 - a) * 40, s, a, "center")
    if p.get("sub"):
        b = 1.0 if instant else seg(t, 0.2 + n * gap, 0.6)
        para(cr, p["sub"], W / 2, y0 + n * size * 1.4 + 60, 44, MUTED, b, align="center")


def cards(cr, t, p, dur):
    brand_tag(cr)
    y = heading(cr, t, p) + 80
    rows = p["rows"]
    step = 0.7
    for i, r in enumerate(rows):
        a = seg(t, 0.8 + i * step, 0.6)
        h = 210
        yy = y + i * (h + 40)
        x = X0 + (1 - a) * 120
        card(cr, x, yy, X1 - X0, h, a)
        icon = r.get("icon", "cross")
        if icon == "cross":
            cross(cr, x + 80, yy + h / 2, 70, RED, a)
        elif icon == "dot":
            circle(cr, x + 80, yy + h / 2, 22, AMBER, a)
        else:
            check(cr, x + 80, yy + h / 2, 70, MINT, a)
        text(cr, r["title"], x + 150, yy + 90, 44, WHITE, a, "Bold")
        para(cr, r.get("body", ""), x + 150, yy + 145, 32, SOFT, a, maxw=X1 - X0 - 190)
    caption(cr, t, p, 0.8 + len(rows) * step)


def checklist(cr, t, p, dur):
    brand_tag(cr)
    y = heading(cr, t, p) + 60
    rows = p["rows"]
    stamp = p.get("stamp", "BLOCKED")
    step = p.get("step", 0.55)
    rh = 118 if len(rows) <= 6 else 102
    gap = 150 if len(rows) <= 6 else 126
    for i, r in enumerate(rows):
        a = seg(t, 0.6 + i * step, 0.35)
        st = seg(t, 0.6 + i * step + 0.25, 0.2)
        yy = y + i * gap
        x = X0 + (1 - a) * 80
        card(cr, x, yy, X1 - X0, rh, a)
        text(cr, r, x + 40, yy + rh / 2 + 13, 36, WHITE, a, "Semi")
        if st > 0:
            font(cr, 30, "Extra")
            lw = adv(cr, stamp)
            sx = x + X1 - X0 - 40 - lw
            scale = 1.0 + 0.6 * (1 - st)
            cr.save()
            cr.translate(sx + lw / 2, yy + rh / 2 + 10)
            cr.scale(scale, scale)
            text(cr, stamp, -lw / 2, 0, 30, MINT, st, "Extra")
            cr.restore()
    if p.get("counter"):
        done = sum(1 for i in range(len(rows)) if t >= 0.6 + i * step + 0.45)
        c = seg(t, 0.6, 0.3)
        rich(cr, "{mint:%d}/%d %s" % (done, len(rows), p.get("counter_label", "blocked")), W / 2,
             y + len(rows) * gap + 90, 64, c, "center")
    caption(cr, t, p, 0.6 + len(rows) * step + 0.5, y=y + len(rows) * gap + 180)


def logo(cr, t, p, dur):
    pr = seg(t, 0.2, 1.2)
    sh = seg(t, 0.0, 0.8)
    draw_mark(cr, W / 2, 820, 520 * (0.85 + 0.15 * sh), "dark", progress=pr, shield_progress=sh)
    a = seg(t, 1.1, 0.6)
    rich(cr, "{cyan:ZK}-Guardian", W / 2, 1220 + (1 - a) * 30, 112, a, "center")
    if p.get("tagline"):
        b = seg(t, 1.7, 0.6)
        para(cr, p["tagline"], W / 2, 1330, 50, SOFT, b, "Semi", align="center")


def _ring(i, cx=W / 2, cy=1020, r=330):
    ang = math.radians(-90 + 72 * i)
    return cx + r * math.cos(ang), cy + r * math.sin(ang)


def guardians(cr, t, p, dur):
    brand_tag(cr)
    heading(cr, t, p)
    mode = p.get("mode", "split")
    labels = p.get("labels", ["Family", "Best friend", "Your laptop", "Lawyer", "Partner"])
    cx, cy = W / 2, 1020
    lit = (0, 2, 3)
    if mode == "split":
        ga = seg(t, 0.3, 0.6)
        for i in range(5):
            x, y = _ring(i)
            person(cr, x, y, 64, CYAN, ga)
            text(cr, labels[i], x, y + 108, 32, SOFT, ga, "Semi", "center")
        sp = seg(t, 1.5, 1.5)
        for i in range(5):
            gx, gy = _ring(i)
            tx, ty = gx + 58, gy - 58
            x, y = cx + (tx - cx) * sp, cy + (ty - cy) * sp
            s = 1.0 - 0.55 * sp
            rounded_rect(cr, x - 70 * s, y - 42 * s, 140 * s, 84 * s, 16 * s)
            cr.set_source_rgba(*CYAN, 0.95 * ga)
            cr.fill()
            padlock(cr, x, y - 4 * s, 40 * s, NAVY, 0, ga)
        cap_at = 3.2
    elif mode == "prove":
        for i in range(5):
            x, y = _ring(i)
            person(cr, x, y, 64, CYAN)
        pa = seg(t, 0.2, 0.5)
        phone(cr, cx - 70, cy - 120, 140, 240, pa)
        draw_mark(cr, cx, cy, 90, "dark")
        if t > 0.8:
            for k in range(3):
                r = (t * 220 + k * 120) % 360
                circle(cr, cx, cy, 90 + r, CYAN, (1 - r / 360) * 0.6, fill=False, lw=4)
        for j, i in enumerate(lit):
            a = seg(t, 2.0 + j * 0.45, 0.4)
            if a > 0:
                x, y = _ring(i)
                circle(cr, x, y, 64, MINT, a)
                check(cr, x, y, 58, NAVY, a)
        cap_at = 3.4
    else:  # rebuild
        for i in range(5):
            x, y = _ring(i)
            person(cr, x, y, 64, MINT if i in lit else SLATE)
            if p.get("show_labels"):
                text(cr, labels[i], x, y + 108, 32, SOFT if i in lit else SLATE, 1.0, "Semi", "center")
            if p.get("lost") and i not in lit:
                la = seg(t, 0.1, 0.3)
                cross(cr, x + 52, y - 52, 44, RED, la)
                if p.get("lost_labels"):
                    pill(cr, p["lost_labels"][0 if i < 2 else 1], x, y - 120, 28, RED, la)
        back = seg(t, 0.4, 1.3)
        for i in lit:
            gx, gy = _ring(i)
            x, y = gx + (cx - gx) * back, gy + (cy - gy) * back
            rounded_rect(cr, x - 40, y - 24, 80, 48, 10)
            cr.set_source_rgba(*MINT, 1 - 0.9 * seg(t, 1.6, 0.3))
            cr.fill()
        m = seg(t, 1.6, 0.8)
        if m > 0:
            circle(cr, cx, cy, 150, NAVY, m)
            draw_mark(cr, cx, cy, 250 * (0.7 + 0.3 * m), "dark", progress=m, shield_progress=m)
        chips = p.get("chips", [])
        for j, c in enumerate(chips):
            a = seg(t, 2.5 + j * 0.3, 0.4)
            pill(cr, c, W / 2 + (j - (len(chips) - 1) / 2) * 300, 1500 + (1 - a) * 20, 40, CYAN, a)
        cap_at = 3.3
    caption(cr, t, p, cap_at, y=1650 if mode == "rebuild" else 1560)


def zk_door(cr, t, p, dur):
    """Prove you know the secret without showing it: the lock opens, the key stays hidden."""
    brand_tag(cr)
    heading(cr, t, p)
    yx, gx, ly = 260, 820, 1010
    a = seg(t, 0.2, 0.5)
    person(cr, yx, ly, 90, CYAN, a)
    text(cr, p.get("you", "You"), yx, ly + 150, 36, WHITE, a, "Bold", "center")
    person(cr, gx, ly, 90, SOFT, a)
    text(cr, p.get("them", "Verifier"), gx, ly + 150, 36, WHITE, a, "Bold", "center")
    # the secret, hidden in a sealed box above "you"
    b = seg(t, 0.7, 0.5)
    card(cr, yx - 110, ly - 300, 220, 110, b, edge=CYAN)
    text(cr, "•••••••", yx, ly - 232, 44, CYAN, b, "Extra", "center")
    text(cr, p.get("secret_label", "your secret"), yx, ly - 320, 28, MUTED, b, "Semi", "center")
    # padlock between them opens
    op = seg(t, 2.0, 0.8)
    col = MINT if op > 0.5 else SOFT
    padlock(cr, W / 2, ly - 10, 150, col, op, a)
    if t > 1.2:
        k = seg(t, 1.2, 0.8)
        cr.set_line_width(6)
        cr.set_dash([14, 12])
        cr.move_to(yx + 100, ly)
        cr.line_to(yx + 100 + (W / 2 - 110 - yx - 100) * k, ly)
        cr.set_source_rgba(*CYAN, 0.8)
        cr.stroke()
        cr.set_dash([])
    c = seg(t, 2.9, 0.5)
    if c > 0:
        circle(cr, gx + 70, ly - 80, 40, MINT, c)
        check(cr, gx + 70, ly - 80, 40, NAVY, c)
        pill(cr, p.get("learned", "Convinced. Learned nothing."), W / 2, ly + 300, 36, MINT, c)
    caption(cr, t, p, 3.6)


def challenge(cr, t, p, dur):
    """Guardian sends a fresh challenge; phone answers with a proof; a replay fails."""
    brand_tag(cr)
    heading(cr, t, p)
    px, gx, y = 250, 830, 1000
    phone(cr, px - 75, y - 130, 150, 260)
    draw_mark(cr, px, y, 90, "dark")
    text(cr, p.get("left", "New phone"), px, y + 190, 34, WHITE, 1, "Bold", "center")
    person(cr, gx, y, 90, CYAN)
    text(cr, p.get("right", "Guardian"), gx, y + 190, 34, WHITE, 1, "Bold", "center")
    steps = p.get("steps", ["challenge: fresh random number", "proof: 65 bytes", "verified, learned nothing",
                            "replay the same proof?"])
    # 1: challenge travels right -> left
    k1 = seg(t, 0.6, 0.9)
    if k1 > 0:
        x = gx - 120 - (gx - px - 240) * k1
        pill(cr, steps[0], x if k1 < 1 else W / 2, y - 260, 30, CYAN, 1)
    k2 = seg(t, 1.9, 0.9)
    if k2 > 0:
        x = px + 120 + (gx - px - 240) * k2
        pill(cr, steps[1], x if k2 < 1 else W / 2, y - 150, 30, MINT, 1)
    k3 = seg(t, 3.0, 0.4)
    if k3 > 0:
        circle(cr, gx + 75, y - 75, 40, MINT, k3)
        check(cr, gx + 75, y - 75, 40, NAVY, k3)
        pill(cr, steps[2], W / 2, y + 300, 32, MINT, k3)
    k4 = seg(t, 4.0, 0.4)
    if k4 > 0 and len(steps) > 3:
        w = pill(cr, steps[3], W / 2, y + 420, 32, RED, k4)
        k5 = seg(t, 4.6, 0.3)
        if k5 > 0:
            text(cr, p.get("rejected", "REJECTED"), W / 2 + w / 2 + 20, y + 432, 32, RED, k5, "Extra")
    caption(cr, t, p, 5.0, y=1640)


def chains(cr, t, p, dur):
    brand_tag(cr)
    y = heading(cr, t, p)
    a = seg(t, 0.4, 0.5)
    top = y + 60
    card(cr, W / 2 - 230, top, 460, 120, a, edge=CYAN)
    text(cr, p.get("root", "Your 24 words"), W / 2, top + 75, 46, WHITE, a, "Extra", "center")
    rows = p["rows"]
    # a spine down the left edge with a branch into each card
    spine = seg(t, 1.0, 0.4 + 0.6 * len(rows))
    cr.set_line_width(4)
    cr.move_to(X0 - 30, top + 60)
    cr.line_to(X0 - 30, top + 60 + (230 + (len(rows) - 1) * 300 + 60) * spine)
    cr.set_source_rgba(*CYAN, 0.5)
    cr.stroke()
    cr.move_to(W / 2 - 230, top + 60)
    cr.line_to(X0 - 30, top + 60)
    cr.set_source_rgba(*CYAN, 0.5 * a)
    cr.stroke()
    for i, r in enumerate(rows):
        b = seg(t, 1.2 + i * 0.6, 0.5)
        yy = top + 230 + i * 300
        cr.move_to(X0 - 30, yy + 120)
        cr.line_to(X0, yy + 120)
        cr.set_source_rgba(*CYAN, 0.5 * b)
        cr.stroke()
        card(cr, X0, yy, X1 - X0, 240, b)
        text(cr, r["name"], X0 + 40, yy + 72, 48, WHITE, b, "Extra")
        text(cr, r.get("network", ""), X1 - 40, yy + 72, 30, MINT, b, "Semi", "right")
        text(cr, r.get("path", ""), X0 + 40, yy + 130, 30, CYAN, b, "Mono")
        text(cr, r.get("address", ""), X0 + 40, yy + 190, 28, SOFT, b, "Mono")
    caption(cr, t, p, 1.2 + len(rows) * 0.6 + 0.4, y=top + 230 + len(rows) * 300 + 40)


def terminal(cr, t, p, dur):
    brand_tag(cr)
    y = heading(cr, t, p, size=p.get("title_size", 64))
    top = y + 40
    lines = p["lines"]
    fs = p.get("font_size", 33)
    lh = int(fs * 1.75)
    hgt = 110 + len(lines) * lh
    rounded_rect(cr, 60, top, W - 120, hgt, 24)
    cr.set_source_rgb(0.035, 0.05, 0.08)
    cr.fill_preserve()
    cr.set_line_width(2.5)
    cr.set_source_rgb(0.25, 0.32, 0.43)
    cr.stroke()
    for i, col in enumerate([(0.93, 0.37, 0.36), (0.96, 0.75, 0.31), (0.38, 0.79, 0.34)]):
        circle(cr, 100 + i * 30, top + 36, 9, col)
    text(cr, p.get("window", "terminal"), W / 2, top + 46, 26, MUTED, 1, "Semi", "center")
    per = p.get("line_time", 0.42)
    for i, line in enumerate(lines):
        st = 0.5 + i * per
        a = seg(t, st, 0.15)
        if a <= 0:
            break
        rich(cr, line, 92, top + 110 + i * lh, fs, a, weight="Mono", default=SOFT)
    if t < 0.5 + len(lines) * per:
        n = int((t - 0.5) / per) if t > 0.5 else 0
        if int(t * 2) % 2 == 0:
            cr.rectangle(96, top + 110 + n * lh - 24, 14, 30)
            cr.set_source_rgba(*SOFT, 0.8)
            cr.fill()
    caption(cr, t, p, 0.5 + len(lines) * per + 0.3, y=top + hgt + 90)


def counter(cr, t, p, dur):
    a = seg(t, 0.1, 0.5)
    font(cr, 260, "Extra")
    rich(cr, p["big"], W / 2, 980 + (1 - a) * 40, 260, a, "center")
    b = seg(t, 0.6, 0.5)
    para(cr, p.get("label", ""), W / 2, 1120, 52, SOFT, b, "Semi", align="center")
    if p.get("sub"):
        c = seg(t, 1.2, 0.5)
        para(cr, p["sub"], W / 2, 1330, 40, MUTED, c, align="center")


def end(cr, t, p, dur):
    a = seg(t, 0.0, 0.7)
    draw_mark(cr, W / 2, 620, 340, "dark", progress=a, shield_progress=a)
    b = seg(t, 0.4, 0.6)
    rich(cr, "{cyan:ZK}-Guardian", W / 2, 940, 104, b, "center")
    facts = p.get("facts", [])
    for i, f in enumerate(facts):
        c = seg(t, 1.0 + i * 0.35, 0.5)
        rich(cr, f, W / 2, 1080 + i * 72, 42, c, "center", "Semi")
    d = seg(t, 1.2 + len(facts) * 0.35, 0.6)
    if p.get("cta"):
        text(cr, p["cta"], W / 2, 1110 + len(facts) * 72 + 90, 58, WHITE, d, "Extra", "center")
    e = seg(t, 1.6 + len(facts) * 0.35, 0.6)
    text(cr, p.get("disclaimer", "Prototype · not audited · not financial advice"), W / 2,
         1110 + len(facts) * 72 + 170, 30, MUTED, e, "Regular", "center")


TIER_COLORS = {"S": MINT, "A": CYAN, "B": (0.56, 0.62, 1.0), "C": AMBER, "D": (0.98, 0.58, 0.30), "F": RED}


def tierlist(cr, t, p, dur):
    """Tier grid S..F; items pop into their row one by one, the newest item's reason shows below."""
    brand_tag(cr)
    y = heading(cr, t, p, y0=300, size=70) + 30
    tiers = p.get("tiers", ["S", "A", "B", "C", "D", "F"])
    rh, gap = 128, 12
    ga = seg(t, 0.15, 0.4)
    rows_y = {}
    for i, tier in enumerate(tiers):
        yy = y + i * (rh + gap)
        rows_y[tier] = yy
        col = TIER_COLORS.get(tier, SOFT)
        rounded_rect(cr, X0, yy, X1 - X0, rh, 18)
        cr.set_source_rgba(*NAVY_2, 0.9 * ga)
        cr.fill()
        rounded_rect(cr, X0, yy, 120, rh, 18)
        cr.set_source_rgba(*col, 0.95 * ga)
        cr.fill()
        text(cr, tier, X0 + 60, yy + rh / 2 + 22, 64, NAVY, ga, "Extra", "center")
    items = p["items"]
    start = p.get("from", 0)
    step = p.get("step", 1.7)
    t0 = 0.6
    used = {k: X0 + 150 for k in tiers}
    current = None
    for idx, it in enumerate(items):
        if idx < start:
            a, pop = 1.0, 1.0
        else:
            k = idx - start
            a = seg(t, t0 + k * step, 0.25)
            pop = seg(t, t0 + k * step, 0.35)
            if a > 0:
                current = (it, seg(t, t0 + k * step + 0.1, 0.35))
        tier = it["tier"]
        font(cr, 30, "Semi")
        w = adv(cr, it["label"]) + 48
        x = used[tier]
        used[tier] += w + 16
        if a <= 0:
            continue
        cy = rows_y[tier] + rh / 2
        sc = 0.6 + 0.4 * ease(pop) + 0.12 * math.sin(math.pi * pop)
        cr.save()
        cr.translate(x + w / 2, cy)
        cr.scale(sc, sc)
        col = TIER_COLORS.get(tier, SOFT)
        rounded_rect(cr, -w / 2, -34, w, 68, 34)
        cr.set_source_rgba(*col, 0.22 * a)
        cr.fill_preserve()
        cr.set_line_width(3)
        cr.set_source_rgba(*col, a)
        cr.stroke()
        text(cr, it["label"], 0, 11, 30, WHITE, a, "Semi", "center")
        cr.restore()
    if current:
        it, b = current
        by = y + len(tiers) * (rh + gap) + 70
        col = TIER_COLORS.get(it["tier"], SOFT)
        rich(cr, it.get("headline", it["label"]), W / 2, by, 52, b, "center")
        pill(cr, it["tier"] + " tier", W / 2, by + 62, 28, col, b)
        para(cr, it.get("why", ""), W / 2, by + 140, 38, SOFT, b, align="center")


TEMPLATES = {"tierlist": tierlist, "statement": statement, "cards": cards, "checklist": checklist, "logo": logo, "guardians": guardians,
             "zk_door": zk_door, "challenge": challenge, "chains": chains, "terminal": terminal, "counter": counter,
             "end": end}

FADE = 0.25


def series_tag(cr, label):
    font(cr, 28, "Extra")
    w = adv(cr, label) + 44
    rounded_rect(cr, X1 - w, 100, w, 52, 26)
    cr.set_source_rgba(*CYAN, 0.16)
    cr.fill_preserve()
    cr.set_line_width(2.5)
    cr.set_source_rgba(*CYAN, 1)
    cr.stroke()
    text(cr, label, X1 - w / 2, 136, 28, CYAN, 1, "Extra", "center")


def draw_frame(scene, t):
    dur = scene["dur"]
    surf = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H)
    cr = cairo.Context(surf)
    background(cr)
    cr.push_group()
    TEMPLATES[scene["type"]](cr, t, scene, dur)
    if scene.get("_series") and scene["type"] != "end":
        series_tag(cr, scene["_series"])
    grp = cr.pop_group()
    fade_in = 1.0 if scene.get("instant") else clamp(t / FADE)
    alpha = min(fade_in, clamp((dur - t) / FADE))
    cr.set_source(grp)
    cr.paint_with_alpha(alpha)
    return surf


def draw_cover(cover):
    """Static 9:16 cover / thumbnail."""
    surf = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H)
    cr = cairo.Context(surf)
    background(cr)
    draw_mark(cr, W / 2, 560, 420, "dark")
    lines = cover["title"]
    size = cover.get("size", 104)
    for i, line in enumerate(lines):
        s = fit_size(cr, line, size, X1 - X0)
        rich(cr, line, W / 2, 1000 + i * size * 1.18, s, 1, "center")
    if cover.get("sub"):
        para(cr, cover["sub"], W / 2, 1040 + len(lines) * size * 1.18, 46, SOFT, 1, "Semi", align="center")
    rich(cr, "{cyan:ZK}-Guardian", W / 2, 1560, 54, 0.9, "center")
    return surf
