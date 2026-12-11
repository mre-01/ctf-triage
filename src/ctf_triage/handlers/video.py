"""Video forensics handler: ffprobe stream metadata, audio extraction (recursive), keyframe sampling."""

from __future__ import annotations

import os

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.runner import find_tool, run_cmd


def run_video_analysis(ctx: NodeContext) -> None:
    path = ctx.node.info.path
    if not find_tool("ffmpeg"):
        ctx.add_note("ffmpeg not installed; skipping video analysis.")
        return

    # 1. Probe streams & metadata
    if find_tool("ffprobe"):
        probe = run_cmd(["ffprobe", "-v", "quiet", "-show_format", "-show_streams", path], timeout=20)
        if probe.returncode == 0 and probe.stdout.strip():
            ctx.write_text_artifact("ffprobe_report.txt", probe.stdout, source="ffprobe")
            ctx.scan_and_record(probe.stdout, source="ffprobe")

    # 2. Extract audio track (queued for recursion -> spectrogram + WAV LSB!)
    audio_out = os.path.join(ctx.node.work_dir, "extracted_audio.wav")
    res_aud = run_cmd(
        ["ffmpeg", "-y", "-v", "error", "-i", path, "-vn", "-acodec", "pcm_s16le", audio_out],
        timeout=ctx.config.tool_timeout,
    )
    if res_aud.returncode == 0 and os.path.isfile(audio_out) and os.path.getsize(audio_out) > 100:
        ctx.register_artifact(audio_out, kind="extracted", source="ffmpeg_audio", queue_for_recursion=True)

    # 3. Extract up to 12 keyframes for visual inspection
    frames_dir = os.path.join(ctx.node.work_dir, "video_frames")
    os.makedirs(frames_dir, exist_ok=True)
    run_cmd(
        [
            "ffmpeg",
            "-y",
            "-v",
            "error",
            "-i",
            path,
            "-vf",
            "fps=1",
            "-vframes",
            "12",
            os.path.join(frames_dir, "frame_%03d.png"),
        ],
        timeout=ctx.config.tool_timeout,
    )
    frame_targets = []
    for fname in sorted(os.listdir(frames_dir))[:12]:
        fpath = os.path.join(frames_dir, fname)
        ctx.register_artifact(fpath, kind="image", source="video_frames")
        frame_targets.append((fname, fpath))

    if frame_targets:
        from ctf_triage.handlers.vision import run_ocr_on_images, scan_qr_codes

        scan_qr_codes(ctx, frame_targets, include_ctf_variants=True)
        if ctx.config.deep_ocr:
            run_ocr_on_images(ctx, frame_targets, include_inverted=True)
