# Media pipeline

Source for the ZK-Guardian explainer videos (TikTok / X). Everything is drawn in code (cairo) with
code-generated music, so it can be re-rendered exactly.

- `videos.json` - every video: scenes, on-screen text, captions, hashtags
- `render_videos.py` + `engine.py` + `brand.py` + `music.py` - renders a video: `python3 render_videos.py <id>`
- `tools/hook_recut.py` - re-renders only the opening scene with motion from frame 1 (fast hook)
- `tools/safezone.py` - fits a finished video inside TikTok's safe area (clear of top bar, side buttons, caption)
- `tiktok_queue.json` - the posting schedule used in December 2026

Rules for anything published: prototype, test networks only, not audited, not financial advice;
never "unhackable" or "guaranteed".
