"""Re-cut a rendered video so its first second moves.

Re-renders only the opening scene with a "hook" treatment (zoom punch-in, fast
staggered lines, drifting background, slow push-in), then joins it to the rest
of the existing video by stream copy (scene files each start on a keyframe) and
keeps the original audio track.

usage: python3 hook_recut.py <video_id> [--still]
"""
import json
import math
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
import cairocffi as cairo  # noqa: E402
import engine as E  # noqa: E402

MK = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
OUT = os.path.join(MK, "out")
HOOKDIR = os.path.join(MK, "out_hook")


def drift_background(cr, t):
    g = cairo.LinearGradient(0, 0, 0, E.H)
    g.add_color_stop_rgb(0, *E.NAVY)
    g.add_color_stop_rgb(1, 0.027, 0.047, 0.090)
    cr.set_source(g)
    cr.paint()
    off = (t * 40) % 90
    cr.set_source_rgba(1, 1, 1, 0.045)
    for y in range(60 - 90, E.H + 90, 90):
        for x in range(60, E.W, 90):
            cr.arc(x, y + off, 2.4, 0, 2 * math.pi)
            cr.fill()


def hook_statement(cr, t, p, dur):
    lines = p["lines"]
    size = p.get("size", 92)
    n = len(lines)
    y0 = p.get("y", 960 - (n - 1) * size * 0.7)
    step = 0.11
    for i, line in enumerate(lines):
        a = 1.0 if i == 0 else E.seg(t, (i - 1) * step + 0.05, 0.22)
        s = E.fit_size(cr, line, size, E.X1 - E.X0)
        rich_y = y0 + i * size * 1.4 + (1 - a) * 70
        E.rich(cr, line, E.W / 2, rich_y, s, a, "center")
    if p.get("sub"):
        b = E.seg(t, (n - 1) * step + 0.15, 0.3)
        E.para(cr, p["sub"], E.W / 2, y0 + n * size * 1.4 + 60, 44, E.MUTED, b, align="center")
    # a cyan sweep under the lines that keeps moving for the whole scene
    yb = y0 + n * size * 1.4 - size * 0.55
    w = (E.X1 - E.X0) * 0.55
    x = E.X0 + ((t * 0.6) % 1.0) * ((E.X1 - E.X0) + w) - w
    cr.save()
    cr.rectangle(E.X0, yb - 3, E.X1 - E.X0, 6)
    cr.clip()
    lg = cairo.LinearGradient(x, 0, x + w, 0)
    lg.add_color_stop_rgba(0, *E.CYAN, 0)
    lg.add_color_stop_rgba(0.5, *E.CYAN, 0.85)
    lg.add_color_stop_rgba(1, *E.CYAN, 0)
    cr.set_source(lg)
    cr.rectangle(x, yb - 3, w, 6)
    cr.fill()
    cr.restore()


def draw_hook(scene, t):
    dur = scene["dur"]
    surf = cairo.ImageSurface(cairo.FORMAT_RGB24, E.W, E.H)
    cr = cairo.Context(surf)
    drift_background(cr, t)
    cr.push_group()
    hook_statement(cr, t, scene, dur)
    if scene.get("_series"):
        E.series_tag(cr, scene["_series"])
    grp = cr.pop_group()
    punch = 0.10 * (1 - E.ease(E.clamp(t / 0.45)))
    push = 0.035 * (t / dur)
    s = 1 + punch + push
    cr.translate(E.W / 2, E.H / 2)
    cr.scale(s, s)
    cr.translate(-E.W / 2, -E.H / 2)
    cr.set_source(grp)
    cr.paint_with_alpha(E.clamp((dur - t) / E.FADE))
    return surf


def main():
    vid = sys.argv[1]
    videos = {v["id"]: v for v in json.load(open(os.path.join(MK, "videos.json")))["videos"]}
    v = videos[vid]
    sc = dict(v["scenes"][0])
    assert sc["type"] == "statement", sc["type"]
    if v.get("series"):
        sc["_series"] = v["series"]
    out = os.path.join(HOOKDIR, vid)
    os.makedirs(out, exist_ok=True)
    if "--still" in sys.argv:
        for tt in (0.0, 0.1, 0.25, 0.6):
            draw_hook(sc, tt).write_to_png(os.path.join(out, f"still_{tt:.2f}.png"))
        return
    n = int(round(sc["dur"] * E.FPS))
    head = os.path.join(out, "head.mp4")
    proc = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "bgr0", "-s",
                             f"{E.W}x{E.H}", "-r", str(E.FPS), "-i", "-", "-c:v", "libx264", "-preset", "veryfast",
                             "-crf", "18", "-pix_fmt", "yuv420p", head], stdin=subprocess.PIPE)
    for i in range(n):
        f = draw_hook(sc, i / E.FPS)
        f.flush()
        proc.stdin.write(bytes(f.get_data()))
    proc.stdin.close()
    assert proc.wait() == 0
    src = os.path.join(OUT, vid, f"{vid}.mp4")
    tail = os.path.join(out, "tail.mp4")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-ss", f"{n / E.FPS:.6f}", "-i", src, "-map", "0:v",
                    "-c", "copy", "-avoid_negative_ts", "make_zero", tail], check=True)
    lst = os.path.join(out, "list.txt")
    with open(lst, "w") as fh:
        fh.write(f"file '{head}'\nfile '{tail}'\n")
    silent = os.path.join(out, "silent.mp4")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy",
                    silent], check=True)
    final = os.path.join(out, f"{vid}.mp4")
    tmp = final[:-4] + ".part.mp4"
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", silent, "-i", src, "-map", "0:v", "-map", "1:a?",
                    "-c", "copy", "-shortest", "-movflags", "+faststart", tmp], check=True)
    os.replace(tmp, final)
    for p in (head, tail, lst, silent):
        os.remove(p)
    print(vid, "ok", os.path.getsize(final))


if __name__ == "__main__":
    main()
