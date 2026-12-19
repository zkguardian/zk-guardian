import cairocffi as cairo, subprocess, sys
sys.path.insert(0, '/home/claude/zk-guardian/media')
import music
W, H, FPS = 1080, 1920, 30
D = [2.6, 3.0, 2.6, 3.4, 3.0]; XF = 0.3
scenes = [cairo.ImageSurface.create_from_png(f'/home/claude/vid/s{i+1}.png') for i in range(5)]
total = sum(D)
music.write_wav('/home/claude/vid/music.wav', music.render(total, style='a', seed=7))
ff = subprocess.Popen(['ffmpeg', '-loglevel', 'error', '-y', '-f', 'rawvideo', '-pix_fmt', 'bgra', '-s', f'{W}x{H}', '-r', str(FPS), '-i', '-',
                       '-i', '/home/claude/vid/music.wav', '-c:v', 'libx264', '-preset', 'veryfast', '-crf', '18', '-pix_fmt', 'yuv420p',
                       '-c:a', 'aac', '-b:a', '160k', '-af', f'afade=t=out:st={total-0.8}:d=0.8', '-shortest', '-movflags', '+faststart',
                       '/home/claude/vid/zkg_qr_demo.tmp.mp4'], stdin=subprocess.PIPE)
surf = cairo.ImageSurface(cairo.FORMAT_ARGB32, W, H); c = cairo.Context(surf)
starts = [sum(D[:i]) for i in range(5)]
def draw(i, u, alpha):
    z = 1.0 + 0.05 * u if i else 1.08 - 0.08 * min(1, u * 1.6)  # hook: quick pull-back for motion at t=0
    c.save(); c.translate(W/2, H/2); c.scale(z, z); c.translate(-W/2, -H/2)
    c.set_source_surface(scenes[i]); c.paint_with_alpha(alpha); c.restore()
for f in range(int(total * FPS)):
    t = f / FPS
    i = max(k for k in range(5) if starts[k] <= t)
    lt = t - starts[i]
    c.set_source_rgb(0.04, 0.06, 0.10); c.paint()
    draw(i, lt / D[i], 1.0)
    if i < 4 and lt > D[i] - XF:
        draw(i + 1, 0.0, (lt - (D[i] - XF)) / XF)
    surf.flush(); ff.stdin.write(bytes(surf.get_data()))
ff.stdin.close(); ff.wait()
print('exit', ff.returncode)
