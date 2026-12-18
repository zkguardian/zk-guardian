#!/usr/bin/env python3
"""Original background music for ZK-Guardian videos (no samples, no copyright).

Synthesizes a soft, techy ambient bed: warm detuned pad, sub bass, gentle
plucked arpeggio with stereo echo, and a quiet pulse. Every sound is generated
from sine/saw waves and noise in code, so the music is 100% original.

    python music.py out.wav 46.4 [--style a|b|c] [--seed N]
"""
import sys
import wave

import numpy as np
from scipy.signal import butter, sosfilt

SR = 44100
NOTE = {"C": 0, "C#": 1, "D": 2, "D#": 3, "E": 4, "F": 5, "F#": 6, "G": 7, "G#": 8, "A": 9, "A#": 10, "B": 11}

# Chord progressions (root, quality). Each chord lasts 2 bars.
STYLES = {
    "a": {"bpm": 96, "chords": [("A", "m"), ("F", ""), ("C", ""), ("G", "")]},       # hopeful, steady
    "b": {"bpm": 100, "chords": [("D", "m"), ("A#", ""), ("F", ""), ("C", "")]},     # driving, curious
    "c": {"bpm": 90, "chords": [("E", "m"), ("C", ""), ("G", ""), ("D", "")]},       # calm, reflective
    # tense: slow minor, sparse plucks, darker pad, heartbeat kick (for "horror story" videos)
    "tense": {"bpm": 84, "chords": [("C", "m"), ("G#", ""), ("F", "m"), ("G", "")],
              "cutoff": 900, "arp_skip": 0.55, "arp_gain": 0.8, "heartbeat": True},
    # bright: quicker major loop, open pad, kick on every beat (for tier lists / speed rounds)
    "bright": {"bpm": 116, "chords": [("C", ""), ("G", ""), ("A", "m"), ("F", "")],
               "cutoff": 2300, "arp_skip": 0.0, "arp_gain": 1.0, "four_floor": True},
}


def hz(name, octave):
    return 440.0 * 2 ** ((NOTE[name] + 12 * (octave + 1) - 69) / 12)


def chord_tones(root, quality):
    r = NOTE[root]
    third = 3 if quality == "m" else 4
    names = list(NOTE.keys())
    return [names[(r + iv) % 12] for iv in (0, third, 7)], r


def saw(freq, t):
    return 2.0 * ((freq * t) % 1.0) - 1.0


def lowpass(x, cutoff):
    return sosfilt(butter(2, cutoff, btype="low", fs=SR, output="sos"), x)


def render(duration, style="a", seed=1):
    rng = np.random.default_rng(seed)
    st = STYLES[style]
    beat = 60.0 / st["bpm"]
    bar = 4 * beat
    seg = 2 * bar
    n = int(duration * SR)
    t = np.arange(n) / SR
    left = np.zeros(n)
    right = np.zeros(n)

    i = 0
    start = 0.0
    while start < duration:
        root, q = st["chords"][i % len(st["chords"])]
        tones, r = chord_tones(root, q)
        a, b = int(start * SR), min(n, int((start + seg + 0.6) * SR))
        tt = t[a:b] - start
        env = np.minimum(1, tt / 0.9) * np.clip((seg + 0.6 - tt) / 0.9, 0, 1)
        # Pad: 3 tones x 2 detuned saws, warm low-pass
        pad = np.zeros(b - a)
        for k, name in enumerate(tones):
            f = hz(name, 4)
            pad += saw(f * 1.004, tt) + saw(f * 0.996, tt + 0.13)
        pad = lowpass(pad, st.get("cutoff", 1500)) * env * 0.045
        # Sub bass on the root
        sub = np.sin(2 * np.pi * hz(root, 2) * tt) * env * 0.045
        left[a:b] += pad * 1.0 + sub
        right[a:b] += pad * 0.92 + sub
        # Arpeggio: eighth notes over the chord, octave 5
        pattern = [0, 1, 2, 1, 0, 2, 1, 2] if rng.random() < 0.5 else [0, 2, 1, 2, 0, 1, 2, 1]
        for step in range(16):
            ts = start + step * beat / 2
            if ts >= duration or (step % 8 == 7 and rng.random() < 0.5):
                continue
            if rng.random() < st.get("arp_skip", 0.0):
                continue
            name = tones[pattern[step % 8]]
            f = hz(name, 5)
            s0 = int(ts * SR)
            L = min(int(0.45 * SR), n - s0)
            if L <= 0:
                continue
            tl = np.arange(L) / SR
            note = (np.sin(2 * np.pi * f * tl) + 0.25 * np.sin(4 * np.pi * f * tl)) * np.exp(-tl / 0.18) * 0.07 * st.get("arp_gain", 1.0)
            pan = 0.5 + 0.35 * np.sin(step * 0.7)
            left[s0:s0 + L] += note * (1 - pan) * 1.6
            right[s0:s0 + L] += note * pan * 1.6
            # dotted-eighth echo, opposite side
            e0 = s0 + int(0.75 * beat * SR)
            EL = min(L, n - e0)
            if EL > 0:
                left[e0:e0 + EL] += note[:EL] * pan * 0.7
                right[e0:e0 + EL] += note[:EL] * (1 - pan) * 0.7
        # Pulse: soft kick on beats 1 and 3, quiet shaker on off-beats
        for bt in range(8):
            ts = start + bt * beat
            if ts >= duration or ts < 2 * beat:  # let the hook land first
                continue
            s0 = int(ts * SR)
            kick_now = bt % 2 == 0 or st.get("four_floor")
            if st.get("heartbeat"):
                kick_now = bt % 4 == 0
            if kick_now:
                L = min(int(0.3 * SR), n - s0)
                tl = np.arange(L) / SR
                freq = 45 + 70 * np.exp(-tl / 0.04)
                kick = np.sin(2 * np.pi * np.cumsum(freq) / SR) * np.exp(-tl / 0.12) * 0.08
                left[s0:s0 + L] += kick
                right[s0:s0 + L] += kick
                if st.get("heartbeat"):  # second, softer thump right after
                    d0 = s0 + int(0.22 * SR)
                    DL = min(L, n - d0)
                    if DL > 0:
                        left[d0:d0 + DL] += kick[:DL] * 0.6
                        right[d0:d0 + DL] += kick[:DL] * 0.6
            h0 = s0 + int(beat / 2 * SR)
            L = min(int(0.05 * SR), n - h0)
            if L > 0:
                noise = rng.standard_normal(L) * np.exp(-np.arange(L) / SR / 0.012) * 0.012
                noise = noise - lowpass(noise, 6000)
                left[h0:h0 + L] += noise
                right[h0:h0 + L] += noise
        start += seg
        i += 1

    fade = np.ones(n)
    fi, fo = int(0.4 * SR), int(1.6 * SR)
    fade[:fi] = np.linspace(0, 1, fi)
    fade[-fo:] = np.linspace(1, 0, fo)
    hp = butter(2, 45, btype="high", fs=SR, output="sos")
    left, right = sosfilt(hp, left), sosfilt(hp, right)
    stereo = np.stack([left * fade, right * fade], axis=1)
    stereo /= max(1e-9, np.abs(stereo).max()) / 0.7
    return stereo


def write_wav(path, stereo):
    data = (np.clip(stereo, -1, 1) * 32767).astype("<i2")
    with wave.open(path, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(data.tobytes())


if __name__ == "__main__":
    out, dur = sys.argv[1], float(sys.argv[2])
    style = sys.argv[sys.argv.index("--style") + 1] if "--style" in sys.argv else "a"
    seed = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 1
    write_wav(out, render(dur, style, seed))
