import cairocffi as cairo, math
W, H = 1080, 1350
BG0, BG1 = (0.95, 0.93, 0.89), (0.99, 0.97, 0.93)   # warm paper
INK, DIM, ACC, OK = (0.10, 0.13, 0.20), (0.38, 0.42, 0.50), (0.13, 0.50, 0.85), (0.16, 0.62, 0.42)
SKIN = [(0.98, 0.84, 0.72), (0.87, 0.67, 0.50), (0.66, 0.46, 0.32), (0.45, 0.30, 0.20), (0.93, 0.76, 0.60)]
HAIR = [(0.18, 0.12, 0.08), (0.42, 0.26, 0.14), (0.85, 0.70, 0.35), (0.10, 0.10, 0.10), (0.65, 0.65, 0.68)]
SHIRT = [(0.89, 0.42, 0.35), (0.24, 0.52, 0.78), (0.35, 0.66, 0.50), (0.95, 0.70, 0.25), (0.55, 0.42, 0.75), (0.20, 0.60, 0.65)]

def rr(c, x, y, w, h, r):
    c.new_sub_path(); c.arc(x+w-r, y+r, r, -math.pi/2, 0); c.arc(x+w-r, y+h-r, r, 0, math.pi/2)
    c.arc(x+r, y+h-r, r, math.pi/2, math.pi); c.arc(x+r, y+r, r, math.pi, 1.5*math.pi); c.close_path()

def phone(c, x, y, s, screen=(0.13, 0.50, 0.85), mark=None):
    rr(c, x, y, 34*s, 60*s, 7*s); c.set_source_rgb(0.12, 0.14, 0.20); c.fill()
    rr(c, x+3*s, y+5*s, 28*s, 48*s, 4*s); c.set_source_rgb(*screen); c.fill()
    if mark == 'btc':
        c.set_source_rgb(1, 1, 1); c.select_font_face('Inter', 0, 1); c.set_font_size(26*s)
        xb, yb, tw, th, *_ = c.text_extents('₿'); c.move_to(x+17*s-tw/2-xb, y+30*s+th/2); c.show_text('₿')
    if mark == 'shield':
        cx, cy = x+17*s, y+28*s
        c.move_to(cx, cy-12*s); c.line_to(cx+10*s, cy-7*s); c.line_to(cx+9*s, cy+4*s); c.curve_to(cx+7*s, cy+10*s, cx+2*s, cy+13*s, cx, cy+14*s)
        c.curve_to(cx-2*s, cy+13*s, cx-7*s, cy+10*s, cx-9*s, cy+4*s); c.line_to(cx-10*s, cy-7*s); c.close_path(); c.set_source_rgb(1, 1, 1); c.fill()

def person(c, cx, base, s, k=0, hair='short', hold=None, happy=True, alpha=1.0, mark=None):
    skin, hc, sh = SKIN[k % 5], HAIR[k % 5], SHIRT[k % 6]
    c.push_group()
    # body
    c.move_to(cx-62*s, base); c.curve_to(cx-62*s, base-120*s, cx-40*s, base-150*s, cx, base-150*s)
    c.curve_to(cx+40*s, base-150*s, cx+62*s, base-120*s, cx+62*s, base); c.close_path(); c.set_source_rgb(*sh); c.fill()
    # neck + head
    rr(c, cx-13*s, base-172*s, 26*s, 30*s, 8*s); c.set_source_rgb(*skin); c.fill()
    hy = base-215*s
    if hair == 'long':
        c.arc(cx, hy-4*s, 52*s, math.pi, 2*math.pi); c.rectangle(cx-52*s, hy-4*s, 104*s, 70*s); c.set_source_rgb(*hc); c.fill()
    c.arc(cx, hy, 46*s, 0, 2*math.pi); c.set_source_rgb(*skin); c.fill()
    c.set_source_rgb(*hc)
    if hair in ('short', 'long'):
        c.arc(cx, hy-6*s, 48*s, math.pi*1.02, math.pi*1.98); c.close_path(); c.fill()
    elif hair == 'bun':
        c.arc(cx, hy-6*s, 48*s, math.pi*1.02, math.pi*1.98); c.close_path(); c.fill(); c.arc(cx, hy-58*s, 20*s, 0, 2*math.pi); c.fill()
    elif hair == 'curly':
        for a in range(0, 181, 30):
            t = math.radians(180 + a); c.arc(cx+44*s*math.cos(t), hy-4*s+40*s*math.sin(t), 17*s, 0, 2*math.pi); c.fill()
    elif hair == 'bald':
        pass
    # face
    c.set_source_rgb(*INK)
    for dx in (-15, 15): c.arc(cx+dx*s, hy+2*s, 4.5*s, 0, 2*math.pi); c.fill()
    c.set_line_width(3.5*s); c.set_line_cap(cairo.LINE_CAP_ROUND)
    if happy: c.arc(cx, hy+12*s, 15*s, math.radians(25), math.radians(155))
    else: c.arc(cx, hy+34*s, 14*s, math.radians(215), math.radians(325))
    c.stroke()
    c.set_source_rgba(0.95, 0.5, 0.5, 0.35)
    for dx in (-28, 28): c.arc(cx+dx*s, hy+16*s, 8*s, 0, 2*math.pi); c.fill()
    # arm holding a phone
    if hold:
        c.set_source_rgb(*sh); c.set_line_width(26*s); c.move_to(cx+40*s, base-105*s); c.curve_to(cx+70*s, base-90*s, cx+80*s, base-120*s, cx+60*s, base-150*s); c.stroke()
        phone(c, cx+38*s, base-205*s, 1.25*s, screen=hold, mark=mark)
        c.set_source_rgb(*skin); c.arc(cx+60*s, base-150*s, 13*s, 0, 2*math.pi); c.fill()
    c.pop_group_to_source(); c.paint_with_alpha(alpha)

def text(c, s, y, size, color=INK, bold=True, x=None):
    c.select_font_face('Inter', 0, 1 if bold else 0); c.set_font_size(size)
    for line in s.split('\n'):
        xb, yb, tw, th, *_ = c.text_extents(line)
        c.move_to((W-tw)/2-xb if x is None else x, y); c.set_source_rgb(*color); c.show_text(line); y += size*1.25
    return y

def frame(n, draw, step=None):
    surf = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H); c = cairo.Context(surf)
    g = cairo.LinearGradient(0, 0, 0, H); g.add_color_stop_rgb(0, *BG0); g.add_color_stop_rgb(1, *BG1); c.set_source(g); c.paint()
    c.set_source_rgba(0.13, 0.50, 0.85, 0.08); c.arc(W*0.85, H*0.15, 260, 0, 2*math.pi); c.fill()
    c.set_source_rgba(0.95, 0.60, 0.25, 0.08); c.arc(W*0.1, H*0.8, 300, 0, 2*math.pi); c.fill()
    draw(c)
    if step:
        text(c, step, H-60, 26, DIM, False)
    surf.write_to_png(f'/home/claude/pics/zkg_story_{n}.png')

def s1(c):
    text(c, 'Meet Maya.', 200, 84); text(c, 'She keeps her own Bitcoin.\nNo bank, no exchange.', 300, 46, DIM, False)
    person(c, W/2, 1150, 2.2, k=1, hair='long', hold=ACC, mark='btc')
frame(1, s1, '1 / 6  ·  an illustrated story')

def s2(c):
    text(c, 'Then one day…', 200, 84); text(c, 'her phone slips into the lake.', 300, 46, DIM, False)
    person(c, W/2-140, 1150, 2.0, k=1, hair='long', happy=False)
    c.set_source_rgb(0.40, 0.65, 0.88); c.rectangle(0, 1080, W, 270); c.fill()
    c.set_source_rgb(0.30, 0.55, 0.80); c.set_line_width(8)
    for i in range(6):
        c.move_to(0, 1110+i*38); [c.curve_to(x+45, 1095+i*38, x+90, 1125+i*38, x+135, 1110+i*38) for x in range(0, W, 135)]; c.stroke()
    c.save(); c.translate(760, 860); c.rotate(0.5); phone(c, 0, 0, 2.2, screen=ACC, mark='btc'); c.restore()
    c.set_source_rgb(1, 1, 1); c.set_line_width(5)
    for dx, dy in [(-60, 230), (40, 250), (110, 215)]:
        c.arc(800+dx, 870+dy, 14, 0, 2*math.pi); c.stroke()
frame(2, s2, '2 / 6')

def s3(c):
    text(c, 'But years ago,', 190, 76); text(c, 'Maya picked 5 guardians.', 280, 56)
    text(c, 'Each one holds a sealed piece on their own phone.', 370, 36, DIM, False)
    names = [('Mom', 4, 'bun'), ('Dad', 0, 'bald'), ('Leo', 2, 'curly'), ('Sam', 3, 'short'), ('Ana', 0, 'long')]
    for i, (nm, k, hr) in enumerate(names):
        x = 130 + i*205
        y0 = 1000 if i % 2 == 0 else 1100
        person(c, x, y0, 0.95, k=k, hair=hr, hold=ACC, mark='shield')
        text(c, nm, y0+55, 34, INK, True, x - (len(nm)*9))
frame(3, s3, '3 / 6')

def s4(c):
    text(c, '3 of them help.', 200, 80); text(c, 'Not one of them can take it.', 300, 52, ACC)
    text(c, 'They only release their piece after Maya proves\nit is her, using 6 words only she remembers.', 400, 34, DIM, False)
    names = [('Mom', 4, 'bun', True), ('Dad', 0, 'bald', False), ('Leo', 2, 'curly', True), ('Sam', 3, 'short', False), ('Ana', 0, 'long', True)]
    for i, (nm, k, hr, on) in enumerate(names):
        x = 130 + i*205; y0 = 1080
        person(c, x, y0, 0.95, k=k, hair=hr, hold=OK if on else (0.6, 0.62, 0.66), mark='shield', alpha=1.0 if on else 0.35)
        if on:
            c.set_source_rgb(*OK); c.arc(x+55, y0-300, 26, 0, 2*math.pi); c.fill()
            c.set_source_rgb(1, 1, 1); c.set_line_width(7); c.move_to(x+42, y0-300); c.line_to(x+52, y0-289); c.line_to(x+69, y0-312); c.stroke()
        text(c, nm, y0+55, 34, INK if on else DIM, True, x - (len(nm)*9))
frame(4, s4, '4 / 6')

def s5(c):
    text(c, 'Her Bitcoin is back.', 200, 80); text(c, 'New phone, same wallet, same addresses.', 300, 44, DIM, False)
    person(c, W/2, 1150, 2.2, k=1, hair='long', hold=OK, mark='btc')
    c.set_source_rgb(*OK); c.arc(W/2+250, 620, 60, 0, 2*math.pi); c.fill()
    c.set_source_rgb(1, 1, 1); c.set_line_width(14); c.move_to(W/2+222, 620); c.line_to(W/2+243, 643); c.line_to(W/2+280, 598); c.stroke()
frame(5, s5, '5 / 6')

def s6(c):
    text(c, 'ZK-Guardian', 520, 104); text(c, 'Proof-of-Owner Recovery', 615, 50, ACC)
    text(c, 'Your friends can help you recover your Bitcoin,\nbut they can never take it.', 730, 38, INK, False)
    text(c, 'No company. No server. Open source.', 880, 36, DIM, False)
    text(c, 'zkguardian.github.io/zk-guardian', 970, 36, ACC)
    text(c, 'Prototype on test networks only · not audited · not financial advice\nIllustrated story; Maya and her guardians are fictional.', 1180, 24, DIM, False)
    for i, k in enumerate([4, 0, 2, 3, 0]):
        person(c, 250 + i*145, 380, 0.5, k=k, hair=['bun', 'bald', 'curly', 'short', 'long'][i])
frame(6, s6, '6 / 6')
print('ok')
