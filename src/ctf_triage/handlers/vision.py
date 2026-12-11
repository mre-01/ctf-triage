"""Shared vision capabilities: CTF-hardened QR/Barcode reader (zbarimg) and OCR (tesseract)."""

from __future__ import annotations

import os
import struct
import tempfile
import zlib
from typing import Iterable, List, Optional, Set, Tuple

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import find_tool, run_cmd


def _write_png_rgb(path: str, rgb_bytes: bytes, width: int, height: int) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    stride = width * 3
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        start = y * stride
        raw_rows.extend(rgb_bytes[start : start + stride])
    idat = zlib.compress(bytes(raw_rows), level=6)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", idat))
        f.write(chunk(b"IEND", b""))


def _load_rgb_array(image_path: str):
    """Load an image as (H, W, 3) uint8 numpy array via Pillow or ffmpeg fallback."""
    try:
        import numpy as np  # type: ignore
    except ImportError:
        return None

    try:
        from PIL import Image  # type: ignore

        with Image.open(image_path) as img:
            rgb = img.convert("RGB")
            return np.asarray(rgb, dtype=np.uint8)
    except Exception:
        pass

    ffmpeg_exe = find_tool("ffmpeg")
    ffprobe_exe = find_tool("ffprobe")
    if not ffmpeg_exe or not ffprobe_exe:
        return None

    probe = run_cmd(
        ["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width,height", "-of", "csv=s=x:p=0", image_path],
        timeout=10,
    )
    if probe.returncode != 0 or "x" not in probe.stdout:
        return None
    try:
        w_s, h_s = probe.stdout.strip().splitlines()[0].split("x")
        width, height = int(w_s), int(h_s)
    except Exception:
        return None
    if width <= 0 or height <= 0 or width * height > 20_000_000:
        return None

    import subprocess

    proc = subprocess.run(
        [ffmpeg_exe, "-v", "error", "-i", image_path, "-vframes", "1", "-f", "rawvideo", "-pix_fmt", "rgb24", "-"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=20,
        check=False,
    )
    expected = width * height * 3
    if proc.returncode != 0 or len(proc.stdout) < expected:
        return None
    return np.frombuffer(proc.stdout[:expected], dtype=np.uint8).reshape((height, width, 3))


def _make_padded_and_inverted_variants(image_path: str, tmp_dir: str, pad: int = 24) -> List[Tuple[str, str]]:
    """Create white-padded (missing quiet-zone) and inverted+padded (white-on-black QR) variants."""
    arr = _load_rgb_array(image_path)
    if arr is None:
        return []

    import numpy as np  # type: ignore

    variants: List[Tuple[str, str]] = []
    h, w, _ = arr.shape

    # 1. White-bordered (quiet-zone) copy
    padded = np.full((h + 2 * pad, w + 2 * pad, 3), 255, dtype=np.uint8)
    padded[pad : pad + h, pad : pad + w, :] = arr
    pad_path = os.path.join(tmp_dir, "padded.png")
    _write_png_rgb(pad_path, padded.tobytes(), w + 2 * pad, h + 2 * pad)
    variants.append(("padded", pad_path))

    # 2. Inverted + white-bordered copy (catches white-on-black inverted QR codes!)
    inv = (255 - arr).astype(np.uint8)
    inv_padded = np.full((h + 2 * pad, w + 2 * pad, 3), 255, dtype=np.uint8)
    inv_padded[pad : pad + h, pad : pad + w, :] = inv
    inv_path = os.path.join(tmp_dir, "inverted_padded.png")
    _write_png_rgb(inv_path, inv_padded.tobytes(), w + 2 * pad, h + 2 * pad)
    variants.append(("inverted+padded", inv_path))

    return variants


def _run_zbar_once(image_path: str) -> List[str]:
    """Run zbarimg on a single image and return decoded payloads."""
    res = run_cmd(["zbarimg", "--quiet", "--raw", image_path], timeout=10)
    if res.returncode != 0 or not res.stdout.strip():
        return []
    return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]


def scan_qr_codes(
    ctx: NodeContext,
    targets: Iterable[Tuple[str, str]],
    include_ctf_variants: bool = True,
) -> List[str]:
    """Scan images for QR/barcodes (with quiet-zone padding & inversion for CTF tricks)."""
    if ctx.config.skip_qr:
        return []
    if not find_tool("zbarimg"):
        ctx.add_note("zbarimg not installed; skipping QR/barcode scan (install zbar-tools).")
        return []

    found_values: List[str] = []
    seen_vals: Set[str] = set()
    log_lines: List[str] = []

    with tempfile.TemporaryDirectory(prefix="ctftriage_qr_") as tmp_dir:
        for label, img_path in targets:
            if not os.path.isfile(img_path):
                continue

            # 1. Direct scan
            decoded = _run_zbar_once(img_path)
            variant_tag = label

            # 2. If direct scan found nothing and CTF variants are enabled, try padded & inverted+padded
            if not decoded and include_ctf_variants:
                for v_name, v_path in _make_padded_and_inverted_variants(img_path, tmp_dir):
                    decoded = _run_zbar_once(v_path)
                    if decoded:
                        variant_tag = f"{label}:{v_name}"
                        break

            for val in decoded:
                if val in seen_vals:
                    continue
                seen_vals.add(val)
                found_values.append(val)
                log_lines.append(f"[{variant_tag}] {val}")
                ctx.add_finding(
                    Finding(
                        kind="decoded",
                        title=f"QR / Barcode Decoded ({variant_tag})",
                        value=val[:400],
                        source=f"qr:{variant_tag}",
                        severity="high",
                    )
                )
                ctx.scan_and_record(val, source=f"qr:{variant_tag}")

    if log_lines:
        prev = ctx.node.tool_outputs.get("qr", "")
        combined = (prev + "\n" if prev else "") + "\n".join(log_lines)
        ctx.set_tool_output("qr", combined)
        ctx.write_text_artifact("qr_report.txt", combined, source="qr")

    return found_values


def _run_tesseract_once(image_path: str, psm: int = 6) -> str:
    """Run tesseract OCR on an image and return cleaned text."""
    res = run_cmd(["tesseract", image_path, "stdout", "--psm", str(psm)], timeout=15)
    if res.returncode != 0:
        return ""
    # Collapse excessive blank lines while preserving meaningful lines
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    return "\n".join(lines)


def _is_meaningful_ocr(text: str) -> bool:
    if not text or len(text) < 3:
        return False
    alnum = sum(1 for c in text if c.isalnum())
    return alnum >= 3 and (alnum / max(1, len(text.replace(" ", "").replace("\n", "")))) >= 0.45


def run_ocr_on_images(
    ctx: NodeContext,
    targets: Iterable[Tuple[str, str]],
    include_inverted: bool = True,
) -> List[str]:
    """Run tesseract OCR on target images (+ inverted variant for light-on-dark CTF text)."""
    if ctx.config.skip_ocr:
        return []
    if not find_tool("tesseract"):
        ctx.add_note("tesseract not installed; skipping OCR (install tesseract).")
        return []

    collected_blocks: List[str] = []
    seen_texts: Set[str] = set()

    with tempfile.TemporaryDirectory(prefix="ctftriage_ocr_") as tmp_dir:
        for label, img_path in targets:
            if not os.path.isfile(img_path):
                continue

            variants: List[Tuple[str, str]] = [(label, img_path)]
            if include_inverted:
                arr = _load_rgb_array(img_path)
                if arr is not None:
                    h, w, _ = arr.shape
                    inv = (255 - arr).astype("uint8")
                    inv_path = os.path.join(tmp_dir, f"inv_{len(collected_blocks)}.png")
                    _write_png_rgb(inv_path, inv.tobytes(), w, h)
                    variants.append((f"{label}:inverted", inv_path))

            for v_label, v_path in variants:
                text = _run_tesseract_once(v_path, psm=6)
                if not _is_meaningful_ocr(text):
                    # Retry with sparse-text mode (PSM 11) for scattered CTF flags
                    text = _run_tesseract_once(v_path, psm=11)
                if not _is_meaningful_ocr(text):
                    continue

                norm = " ".join(text.split())
                if norm in seen_texts:
                    continue
                seen_texts.add(norm)
                collected_blocks.append(f"=== OCR ({v_label}) ===\n{text}")

                found = ctx.scan_and_record(text, source=f"ocr:{v_label}")
                if not found and len(norm) >= 4:
                    ctx.add_finding(
                        Finding(
                            kind="info",
                            title=f"OCR Text Extracted ({v_label})",
                            value=norm[:240],
                            source=f"ocr:{v_label}",
                            severity="low",
                        )
                    )

    if collected_blocks:
        prev = ctx.node.tool_outputs.get("ocr", "")
        combined = (prev + "\n\n" if prev else "") + "\n\n".join(collected_blocks)
        ctx.set_tool_output("ocr", combined)
        ctx.write_text_artifact("ocr_report.txt", combined, source="ocr")

    return collected_blocks
