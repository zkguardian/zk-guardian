#!/usr/bin/env python3
"""Render ZK-Guardian marketing videos from videos.json.

    python render_videos.py                 # every video
    python render_videos.py 02_eight-attacks  # one video
    python render_videos.py --stills        # quick preview PNGs only (no video)

Outputs to ./out/<id>/ : <id>.mp4 (1080x1920, 30 fps, H.264), cover.png,
captions.srt, voiceover.txt, post.txt. Needs: Python 3, cairocffi, ffmpeg,
and the Inter + DejaVu Sans Mono fonts installed (both are in ./fonts).
"""
import json
import os
import subprocess
import sys

from engine import FPS, H, W, draw_cover, draw_frame
from music import render as render_music, write_wav

HERE = os.path.dirname(os.path.abspath(__file__))


def srt_time(s):
    ms = int(round(s * 1000))
    h, ms = divmod(ms, 3600000)
    m, ms = divmod(ms, 60000)
    sec, ms = divmod(ms, 1000)
    return f"{h:02d}:{m:02d}:{sec:02d},{ms:03d}"


def encode_scene(scene, path):
    tmp = path[:-4] + ".part.mp4"
    n = int(round(scene["dur"] * FPS))
    proc = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "bgr0", "-s",
                             f"{W}x{H}", "-r", str(FPS), "-i", "-", "-c:v", "libx264", "-preset", "veryfast",
                             "-crf", "18", "-pix_fmt", "yuv420p", tmp], stdin=subprocess.PIPE)
    for i in range(n):
        surf = draw_frame(scene, i / FPS)
        surf.flush()
        proc.stdin.write(bytes(surf.get_data()))
    proc.stdin.close()
    if proc.wait() != 0:
        raise RuntimeError("ffmpeg failed")
    os.replace(tmp, path)


def render(video, out_root, stills=False):
    vid = video["id"]
    out = os.path.join(out_root, vid)
    os.makedirs(out, exist_ok=True)
    draw_cover(video["cover"]).write_to_png(os.path.join(out, "cover.png"))
    if stills:
        for sc in video["scenes"]:
            if video.get("series"):
                sc["_series"] = video["series"]
        for i, sc in enumerate(video["scenes"]):
            draw_frame(sc, sc["dur"] * 0.85).write_to_png(os.path.join(out, f"still_{i + 1:02d}_{sc['type']}.png"))
        return
    work = os.path.join(out, "_scenes")
    os.makedirs(work, exist_ok=True)
    files, srt, vo, t = [], [], [], 0.0
    for sc in video["scenes"]:
        if video.get("series"):
            sc["_series"] = video["series"]
    for i, sc in enumerate(video["scenes"]):
        path = os.path.join(work, f"{i + 1:02d}_{sc['type']}.mp4")
        encode_scene(sc, path)
        files.append(path)
        if sc.get("say"):
            srt.append(f"{len(srt) + 1}\n{srt_time(t + 0.2)} --> {srt_time(t + sc['dur'] - 0.1)}\n{sc['say']}\n")
            vo.append(f"[{srt_time(t)[3:8]}] {sc['say']}")
        t += sc["dur"]
    lst = os.path.join(work, "list.txt")
    with open(lst, "w") as fh:
        fh.writelines(f"file '{os.path.abspath(f)}'\n" for f in files)
    final = os.path.join(out, f"{vid}.mp4")
    silent = os.path.join(work, "silent.mp4")
    subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", lst, "-c", "copy",
                    "-movflags", "+faststart", silent], check=True)
    music = video.get("music")
    if music:
        # Original, code-generated background music (music.py), mixed quietly.
        wav = os.path.join(work, "music.wav")
        write_wav(wav, render_music(t, music.get("style", "a"), music.get("seed", 1)))
        lufs = music.get("lufs", -20)
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-i", silent, "-i", wav, "-map", "0:v", "-map", "1:a",
                        "-c:v", "copy", "-af", f"loudnorm=I={lufs}:TP=-2:LRA=7", "-ar", "44100", "-c:a", "aac",
                        "-b:a", "160k", "-shortest", "-movflags", "+faststart", final], check=True)
        os.remove(wav)
        os.remove(silent)
    else:
        os.replace(silent, final)
    with open(os.path.join(out, "captions.srt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(srt))
    with open(os.path.join(out, "voiceover.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{video['title']} ({t:.0f} s)\nRead each line when its timestamp comes up.\n\n" + "\n".join(vo) + "\n")
    post = video.get("post", {})
    with open(os.path.join(out, "post.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{post.get('caption', '')}\n\n{post.get('hashtags', '')}\n")
    for f in files:
        os.remove(f)
    os.remove(lst)
    os.rmdir(work)
    print(f"{vid}: {t:.1f} s -> {final}")


def main():
    spec = json.load(open(os.path.join(HERE, "videos.json"), encoding="utf-8"))
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    stills = "--stills" in sys.argv
    out_root = os.path.join(HERE, "out")
    for v in spec["videos"]:
        if not args or v["id"] in args:
            render(v, out_root, stills)


if __name__ == "__main__":
    main()
