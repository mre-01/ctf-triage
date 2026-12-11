"""Audio forensics & steganography handler: spectrogram, WAV LSB extraction, trailing data."""

from __future__ import annotations

import os
import re
import wave

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import find_tool, run_cmd


def _extract_wav_lsb(ctx: NodeContext) -> None:
    """Extract LSB stream from uncompressed PCM WAV samples and search for flags/text."""
    path = ctx.node.info.path
    try:
        with wave.open(path, "rb") as wf:
            params = wf.getparams()
            n_frames = min(wf.getnframes(), 500_000)
            raw = wf.readframes(n_frames)
    except Exception:
        return

    info_txt = (
        f"Channels: {params.nchannels}\n"
        f"Sample Width: {params.sampwidth} bytes\n"
        f"Frame Rate: {params.framerate} Hz\n"
        f"Total Frames: {params.nframes}\n"
        f"Compression: {params.comptype} ({params.compname})"
    )
    ctx.write_text_artifact("wav_info.txt", info_txt, source="wav_info")

    if not raw or params.sampwidth not in (1, 2):
        return

    # Pull LSB of each sample (limit to first 120,000 samples -> 15 KB of LSB bytes)
    step = params.sampwidth
    sample_limit = min(len(raw), 120_000 * step)
    lsb_bytes = bytearray()
    acc = 0
    bit_count = 0
    for i in range(0, sample_limit, step):
        # Little-endian PCM: LSB is bit 0 of the first byte
        acc = (acc << 1) | (raw[i] & 1)
        bit_count += 1
        if bit_count == 8:
            lsb_bytes.append(acc)
            acc = 0
            bit_count = 0

    raw_lsb = bytes(lsb_bytes)
    printable_runs = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{8,}", raw_lsb)]
    if printable_runs:
        text = "\n".join(printable_runs[:200])
        ctx.write_text_artifact("wav_lsb_strings.txt", text, source="wav_lsb")
        found = ctx.scan_and_record(text, source="wav_lsb")
        if found:
            ctx.add_finding(
                Finding(
                    kind="decoded",
                    title="WAV LSB Contains Readable Data",
                    value=printable_runs[0][:200],
                    source="wav_lsb",
                    severity="high",
                )
            )


def run_audio_analysis(ctx: NodeContext) -> None:
    """Generate audio spectrogram via ffmpeg and run WAV LSB extraction."""
    path = ctx.node.info.path

    if find_tool("ffmpeg"):
        spec_path = os.path.join(ctx.node.work_dir, "spectrogram.png")
        res = run_cmd(
            [
                "ffmpeg",
                "-y",
                "-v",
                "error",
                "-i",
                path,
                "-lavfi",
                "showspectrumpic=s=1400x700:legend=1:color=magma",
                spec_path,
            ],
            timeout=ctx.config.tool_timeout,
        )
        if res.returncode == 0 and os.path.isfile(spec_path):
            ctx.register_artifact(spec_path, kind="spectrogram", source="ffmpeg_spectrogram")
            ctx.add_note("Spectrogram generated (check for visual text/flags drawn in frequencies).")
            from ctf_triage.handlers.vision import run_ocr_on_images, scan_qr_codes

            run_ocr_on_images(ctx, [("spectrogram", spec_path)], include_inverted=True)
            scan_qr_codes(ctx, [("spectrogram", spec_path)], include_ctf_variants=True)
    else:
        ctx.add_note("ffmpeg not installed; skipping spectrogram.")

    if ctx.node.info.subtype == "wav":
        _extract_wav_lsb(ctx)
