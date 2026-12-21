import cairocffi as cairo, subprocess, os, sys
sys.path.insert(0, '/home/claude/zk-guardian/media')
W, H, FPS = 1080, 1920, 30
S = '/home/claude/vid/shots/'
BG0, BG1, ACC = (0.04, 0.06, 0.10), (0.06, 0.11, 0.19), (0.22, 0.74, 0.97)

def png(path):
    return cairo.ImageSurface.create_from_png(path)

def rrect(c, x, y, w, h, r):
    c.new_sub_path(); c.arc(x+w-r, y+r, r, -1.5708, 0); c.arc(x+w-r, y+h-r, r, 0, 1.5708)
    c.arc(x+r, y+h-r, r, 1.5708, 3.1416); c.arc(x+r, y+r, r, 3.1416, 4.7124); c.close_path()

def phone(c, shot, x, y, w, crop_y=0, zoom=1.0):
    img = png(S + shot); vw = img.get_width() / zoom; k = w / vw; h = int(w * 1688 / 780)
    crop_x = (img.get_width() - vw) / 2
    crop_y = min(crop_y, img.get_height() - h / k)
    c.save(); rrect(c, x-10, y-10, w+20, h+20, 46); c.set_source_rgb(0.13, 0.17, 0.24); c.fill_preserve()
    c.set_source_rgba(1, 1, 1, 0.18); c.set_line_width(3); c.stroke(); c.restore()
    c.save(); rrect(c, x, y, w, h, 38); c.clip(); c.translate(x - crop_x * k, y - crop_y * k); c.scale(k, k)
    c.set_source_surface(img, 0, 0); c.get_source().set_filter(cairo.FILTER_BEST); c.paint(); c.restore()
    for y0, y1 in ((y, y + 46), (y + h, y + h - 46)):
        g = cairo.LinearGradient(0, y0, 0, y1); g.add_color_stop_rgba(0, 0.035, 0.05, 0.09, 1); g.add_color_stop_rgba(1, 0.035, 0.05, 0.09, 0)
        c.save(); rrect(c, x, y, w, h, 38); c.clip(); c.rectangle(x, min(y0, y1), w, 46); c.set_source(g); c.fill(); c.restore()

def text(c, s, y, size, color=(1, 1, 1), weight=cairo.FONT_WEIGHT_BOLD, maxw=900):
    c.select_font_face('Inter', cairo.FONT_SLANT_NORMAL, weight); c.set_font_size(size)
    for line in s.split('\n'):
        xb, yb, tw, th, xa, ya = c.text_extents(line)
        c.move_to((W - tw) / 2 - xb, y); c.set_source_rgb(*color); c.show_text(line); y += size * 1.22
    return y

def frame(name, draw):
    surf = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H); c = cairo.Context(surf)
    g = cairo.LinearGradient(0, 0, 0, H); g.add_color_stop_rgb(0, *BG0); g.add_color_stop_rgb(1, *BG1); c.set_source(g); c.paint()
    draw(c); surf.write_to_png(f'/home/claude/vid/{name}.png')

PW, PY = 370, 690
L, R = 150, 560
frame('s1', lambda c: (text(c, 'Lost your phone?', 420, 88), text(c, "Don't lose your Bitcoin too.\nBack it up with 5 friends. No company.", 525, 46, (0.75, 0.85, 1), cairo.FONT_WEIGHT_NORMAL),
                       phone(c, 'p_recovered.png', 330, PY + 10, 420, 118)))
frame('s2', lambda c: (text(c, 'Your friend shows a QR', 450, 66), text(c, 'their guardian code', 535, 44, ACC, cairo.FONT_WEIGHT_NORMAL),
                       phone(c, 'g_qr.png', L, PY, PW, 0), phone(c, 'o_scanning.png', R, PY, PW, 68)))
frame('s3', lambda c: (text(c, 'You scan it. Done.', 450, 66), text(c, 'every code is signed', 535, 44, ACC, cairo.FONT_WEIGHT_NORMAL),
                       phone(c, 'g_qr.png', L, PY, PW, 0), phone(c, 'o_scanned.png', R, PY, PW, 0)))
frame('s4', lambda c: (text(c, 'Lost everything?', 450, 66), text(c, '3 friends + your 6 secret words', 535, 44, ACC, cairo.FONT_WEIGHT_NORMAL),
                       phone(c, 'g_release.png', L, PY, PW, 0), phone(c, 'p_recovered.png', R, PY, PW, 118)))
def end(c):
    text(c, 'ZK-Guardian', 680, 110)
    text(c, 'No company. No server.\nOpen source.', 820, 56, (0.75, 0.85, 1), cairo.FONT_WEIGHT_NORMAL)
    text(c, 'Try the demo: zkguardian.github.io', 1070, 44, ACC, cairo.FONT_WEIGHT_NORMAL)
    text(c, 'Prototype · test networks only · not audited\nNot financial advice', 1240, 34, (0.6, 0.65, 0.72), cairo.FONT_WEIGHT_NORMAL)
frame('s5', end)
print('frames ok')
