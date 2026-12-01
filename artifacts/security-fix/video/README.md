# Review video source

The final video is [`docs/media/hold-security-review.mp4`](../../../docs/media/hold-security-review.mp4).
This directory keeps the reproducible text and build scripts, not the generated
PNG, WAV or font files.

Steps used on Windows:

1. Download `Jost.ttf`, `IBMPlexMono-Regular.ttf` and `IBMPlexMono-Medium.ttf`
   into this directory.
2. Render each slide with Edge headless (`--window-size=1920,1080`) from
   `slides.html#1` through `#9`.
3. Run `powershell -ExecutionPolicy Bypass -File tts.ps1` to record
   `narration1.wav` … `narration9.wav` with the installed Zira voice.
4. Run `python build_video.py`; it writes the MP4 to `docs/media/`.
5. Run `python make_srt.py` to regenerate the captions.

The narration is synthetic and the evidence on screen is the captured
`before.json`, `after.json`, test output and CDK template. The video does not
claim a live AWS deployment.
