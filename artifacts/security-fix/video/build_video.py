"""Build the HOLD security-review video from rendered slides and SAPI narration."""

from __future__ import annotations

import subprocess
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT.parent.parent.parent / "docs" / "media" / "hold-security-review.mp4"
GAP_SECONDS = 0.35
SLIDES = [ROOT / f"slide{i}.png" for i in range(1, 10)]
NARRATION = [ROOT / f"narration{i}.wav" for i in range(1, 10)]


def wav_duration(path: Path) -> float:
    with wave.open(str(path), "rb") as wav:
        return wav.getnframes() / wav.getframerate()


def build_audio(path: Path) -> list[float]:
    durations: list[float] = []
    with wave.open(str(NARRATION[0]), "rb") as first:
        channels, width, rate = (
            first.getnchannels(),
            first.getsampwidth(),
            first.getframerate(),
        )
    gap = b"\x00" * int(rate * GAP_SECONDS) * channels * width

    with wave.open(str(path), "wb") as out:
        out.setnchannels(channels)
        out.setsampwidth(width)
        out.setframerate(rate)
        for item in NARRATION:
            with wave.open(str(item), "rb") as wav:
                if (wav.getnchannels(), wav.getsampwidth(), wav.getframerate()) != (
                    channels,
                    width,
                    rate,
                ):
                    raise RuntimeError(f"format mismatch: {item}")
                duration = wav.getnframes() / wav.getframerate()
                durations.append(duration + GAP_SECONDS)
                out.writeframes(wav.readframes(wav.getnframes()))
            out.writeframes(gap)
    return durations


def main() -> None:
    audio = ROOT / "narration-master.wav"
    durations = build_audio(audio)
    total = sum(durations)
    if total > 180:
        raise RuntimeError(f"video is too long: {total:.1f}s")

    concat = ROOT / "slides.ffconcat"
    lines = ["ffconcat version 1.0"]
    for index, (slide, duration) in enumerate(zip(SLIDES, durations, strict=True)):
        lines.append(f"file '{slide.as_posix()}'")
        lines.append(f"duration {duration:.3f}")
        if index == len(SLIDES) - 1:
            lines.append(f"file '{slide.as_posix()}'")
    concat.write_text("\n".join(lines) + "\n", encoding="utf-8")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        "ffmpeg",
        "-y",
        "-hide_banner",
        "-loglevel",
        "warning",
        "-f",
        "concat",
        "-safe",
        "0",
        "-i",
        str(concat),
        "-i",
        str(audio),
        "-vf",
        "fps=30,scale=1920:1080,format=yuv420p",
        "-c:v",
        "libx264",
        "-preset",
        "medium",
        "-crf",
        "18",
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        "-movflags",
        "+faststart",
        "-shortest",
        str(OUT),
    ]
    subprocess.run(cmd, check=True)
    print(f"wrote {OUT} ({total:.1f}s, {OUT.stat().st_size / 1_000_000:.1f} MB)")


if __name__ == "__main__":
    main()
