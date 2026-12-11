"""Image steganography & integrity handler: PNG/JPEG repair, zsteg, steghide, GIF, bit-planes, Morse, QR."""

from __future__ import annotations

import os
import re
import struct
import zlib
from typing import List, Optional, Tuple

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import find_default_wordlist, find_tool, run_cmd

MORSE_TABLE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3",
    "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8",
    "----.": "9", "..--.-": "_", "-.-.--": "!", "-....-": "-",
}


def _write_png_rgb(path: str, rgb_bytes: bytes, width: int, height: int) -> None:
    """Zero-dependency pure-Python PNG writer (RGB24) so bit-planes work even without Pillow."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    stride = width * 3
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # filter type 0
        start = y * stride
        raw_rows.extend(rgb_bytes[start : start + stride])
    idat = zlib.compress(bytes(raw_rows), level=6)

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", idat))
        f.write(chunk(b"IEND", b""))


def _write_png_gray(path: str, gray_bytes: bytes, width: int, height: int) -> None:
    """Zero-dependency pure-Python grayscale PNG writer."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        start = y * width
        raw_rows.extend(gray_bytes[start : start + width])
    idat = zlib.compress(bytes(raw_rows), level=6)

    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n")
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", idat))
        f.write(chunk(b"IEND", b""))


def _load_image_rgba(path: str) -> Optional[Tuple[bytes, int, int]]:
    """Load an image as RGBA bytes using Pillow if available, else ffmpeg fallback."""
    try:
        from PIL import Image  # type: ignore

        with Image.open(path) as img:
            rgba = img.convert("RGBA")
            return rgba.tobytes(), rgba.width, rgba.height
    except Exception:
        pass

    # Fallback via ffprobe + ffmpeg
    if not find_tool("ffmpeg"):
        return None

    probe = run_cmd(
        ["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width,height", "-of", "csv=s=x:p=0", path],
        timeout=10,
    )
    if probe.returncode != 0 or "x" not in probe.stdout:
        return None
    try:
        w_str, h_str = probe.stdout.strip().splitlines()[0].split("x")
        width, height = int(w_str), int(h_str)
    except Exception:
        return None

    if width <= 0 or height <= 0 or width * height > 25_000_000:
        return None

    import subprocess

    ffmpeg_exe = find_tool("ffmpeg")
    if not ffmpeg_exe:
        return None
    try:
        proc = subprocess.run(
            [ffmpeg_exe, "-v", "error", "-i", path, "-vframes", "1", "-f", "rawvideo", "-pix_fmt", "rgba", "-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
        expected = width * height * 4
        if proc.returncode == 0 and len(proc.stdout) >= expected:
            return proc.stdout[:expected], width, height
    except Exception:
        pass
    return None


def _check_png_integrity(ctx: NodeContext) -> None:
    """Inspect PNG chunks (tEXt/zTXt/iTXt), verify IHDR CRC & brute-force dimensions, carve IEND trailing data."""
    path = ctx.node.info.path
    with open(path, "rb") as f:
        data = f.read()

    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) < 33:
        return

    # 1. IHDR CRC check + dimension brute-force
    ihdr_len = struct.unpack(">I", data[8:12])[0]
    ihdr_type = data[12:16]
    if ihdr_type == b"IHDR" and ihdr_len == 13:
        ihdr_data = data[16:29]
        stored_crc = struct.unpack(">I", data[29:33])[0]
        calc_crc = zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF

        if stored_crc != calc_crc:
            orig_w, orig_h = struct.unpack(">II", ihdr_data[:8])
            rest = ihdr_data[8:]
            found_dims = None

            # Fast pass: keep width, brute-force height (most common CTF trick)
            for h in range(1, 6000):
                cand = b"IHDR" + struct.pack(">II", orig_w, h) + rest
                if (zlib.crc32(cand) & 0xFFFFFFFF) == stored_crc:
                    found_dims = (orig_w, h)
                    break

            # Second pass: keep height, brute-force width
            if not found_dims:
                for w in range(1, 6000):
                    cand = b"IHDR" + struct.pack(">II", w, orig_h) + rest
                    if (zlib.crc32(cand) & 0xFFFFFFFF) == stored_crc:
                        found_dims = (w, orig_h)
                        break

            # Third pass: smaller 2D grid
            if not found_dims:
                for w in range(100, 2200, 1):
                    prefix = b"IHDR" + struct.pack(">I", w)
                    for h in range(100, 2200, 1):
                        if (zlib.crc32(prefix + struct.pack(">I", h) + rest) & 0xFFFFFFFF) == stored_crc:
                            found_dims = (w, h)
                            break
                    if found_dims:
                        break

            if found_dims:
                new_w, new_h = found_dims
                fixed = data[:16] + struct.pack(">II", new_w, new_h) + data[24:]
                fixed_path = os.path.join(ctx.node.work_dir, "fixed_dimensions.png")
                with open(fixed_path, "wb") as out:
                    out.write(fixed)
                ctx.register_artifact(fixed_path, kind="fixed", source="png_ihdr_fix", queue_for_recursion=False)
                ctx.add_finding(
                    Finding(
                        kind="anomaly",
                        title="PNG IHDR Dimensions Repaired via CRC32",
                        value=f"Original {orig_w}x{orig_h} -> Repaired {new_w}x{new_h} (saved as fixed_dimensions.png)",
                        source="png_ihdr_fix",
                        severity="high",
                    )
                )
            else:
                ctx.add_finding(
                    Finding(
                        kind="anomaly",
                        title="PNG IHDR CRC Mismatch",
                        value=f"Stored CRC 0x{stored_crc:08x} != Calculated 0x{calc_crc:08x} (dims {orig_w}x{orig_h})",
                        source="png_ihdr_fix",
                        severity="high",
                    )
                )

    # 2. Walk chunks for text metadata (tEXt, zTXt, iTXt) and IEND trailing overlay
    pos = 8
    text_chunks: List[str] = []
    iend_end = None
    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        pos += 12 + length

        if ctype == b"tEXt":
            text_chunks.append(f"[tEXt] {cdata.decode('latin-1', errors='replace')}")
        elif ctype == b"zTXt":
            nul = cdata.find(b"\x00")
            if nul != -1 and nul + 2 <= len(cdata):
                key = cdata[:nul].decode("latin-1", errors="replace")
                try:
                    val = zlib.decompress(cdata[nul + 2 :]).decode("utf-8", errors="replace")
                except Exception:
                    val = "<decompress failed>"
                text_chunks.append(f"[zTXt] {key}: {val}")
        elif ctype == b"iTXt":
            text_chunks.append(f"[iTXt] {cdata.decode('utf-8', errors='replace')}")
        elif ctype == b"IEND":
            iend_end = pos
            break

    if text_chunks:
        chunk_txt = "\n".join(text_chunks)
        ctx.write_text_artifact("png_text_chunks.txt", chunk_txt, source="png_chunks")
        ctx.scan_and_record(chunk_txt, source="png_chunks")

    if iend_end is not None and iend_end < len(data):
        trailing = data[iend_end:]
        if len(trailing) >= 4:
            trail_path = os.path.join(ctx.node.work_dir, "png_trailing_data.bin")
            with open(trail_path, "wb") as tf:
                tf.write(trailing)
            ctx.register_artifact(trail_path, kind="extracted", source="png_trailing", queue_for_recursion=True)
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title="PNG Trailing Data After IEND",
                    value=f"{len(trailing)} bytes appended after IEND chunk (queued for recursive analysis)",
                    source="png_trailing",
                    severity="high",
                )
            )
            ctx.scan_and_record(trailing.decode("latin-1", errors="ignore"), source="png_trailing")

    # Optional pngcheck
    pc = run_cmd(["pngcheck", "-v", path], timeout=15)
    if not pc.missing_tool and pc.stdout:
        ctx.write_text_artifact("pngcheck_report.txt", pc.stdout, source="pngcheck")


def _check_jpeg_integrity(ctx: NodeContext) -> None:
    """Detect JPEG EOI trailing data and SOF dimension mismatches against EXIF."""
    path = ctx.node.info.path
    with open(path, "rb") as f:
        data = f.read()

    if not data.startswith(b"\xff\xd8"):
        return

    # 1. Check trailing bytes after last EOI marker (FF D9)
    eoi = data.rfind(b"\xff\xd9")
    if eoi != -1 and eoi + 2 < len(data):
        trailing = data[eoi + 2 :]
        if len(trailing) >= 4 and not all(b == 0 for b in trailing):
            trail_path = os.path.join(ctx.node.work_dir, "jpeg_trailing_data.bin")
            with open(trail_path, "wb") as tf:
                tf.write(trailing)
            ctx.register_artifact(trail_path, kind="extracted", source="jpeg_trailing", queue_for_recursion=True)
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title="JPEG Trailing Data After EOI (FFD9)",
                    value=f"{len(trailing)} bytes appended after EOI marker (queued for recursive analysis)",
                    source="jpeg_trailing",
                    severity="high",
                )
            )
            ctx.scan_and_record(trailing.decode("latin-1", errors="ignore"), source="jpeg_trailing")

    # 2. Parse SOF0/SOF2 dimensions
    pos = 2
    sof_offset = None
    sof_h = sof_w = None
    while pos + 4 < len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # SOS
            break
        seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        if marker in (0xC0, 0xC1, 0xC2) and pos + 9 < len(data):
            sof_offset = pos + 5
            sof_h, sof_w = struct.unpack(">HH", data[pos + 5 : pos + 9])
            break
        pos += 2 + seg_len

    # Compare against ExifImageHeight / ExifImageWidth if exiftool ran or run quick check
    if sof_offset is not None and sof_h and sof_w:
        exif = run_cmd(["exiftool", "-s3", "-ExifImageWidth", "-ExifImageHeight", path], timeout=10)
        if not exif.missing_tool and exif.stdout.strip():
            lines = [ln.strip() for ln in exif.stdout.strip().splitlines() if ln.strip().isdigit()]
            if len(lines) == 2:
                ew, eh = int(lines[0]), int(lines[1])
                if eh > sof_h or ew > sof_w:
                    fixed = bytearray(data)
                    fixed[sof_offset : sof_offset + 4] = struct.pack(">HH", max(eh, sof_h), max(ew, sof_w))
                    fixed_path = os.path.join(ctx.node.work_dir, "fixed_dimensions.jpg")
                    with open(fixed_path, "wb") as out:
                        out.write(fixed)
                    ctx.register_artifact(fixed_path, kind="fixed", source="jpeg_sof_fix", queue_for_recursion=False)
                    ctx.add_finding(
                        Finding(
                            kind="anomaly",
                            title="JPEG SOF Dimension Mismatch Repaired",
                            value=f"SOF {sof_w}x{sof_h} < EXIF {ew}x{eh} -> Repaired as fixed_dimensions.jpg",
                            source="jpeg_sof_fix",
                            severity="high",
                        )
                    )


def run_image_integrity(ctx: NodeContext) -> None:
    sub = ctx.node.info.subtype
    if sub == "png":
        _check_png_integrity(ctx)
    elif sub == "jpeg":
        _check_jpeg_integrity(ctx)


def run_zsteg(ctx: NodeContext) -> None:
    """Run zsteg on PNG/BMP and extract promising LSB/MSB payloads."""
    path = ctx.node.info.path
    args = ["zsteg", "-a", path] if ctx.config.deep_zsteg else ["zsteg", path]
    res = run_cmd(args, timeout=ctx.config.tool_timeout)
    if res.missing_tool:
        ctx.add_note("zsteg not installed; skipping PNG/BMP LSB scan.")
        return

    out = res.stdout.strip()
    if not out:
        return

    ctx.set_tool_output("zsteg", out)
    ctx.write_text_artifact("zsteg_report.txt", out, source="zsteg")
    ctx.scan_and_record(out, source="zsteg")

    # Extract any channel that looks like embedded text or a known file
    extract_dir = os.path.join(ctx.node.work_dir, "zsteg_extracted")
    extracted = 0
    for line in out.splitlines():
        if ".." not in line:
            continue
        channel = line.split("..", 1)[0].strip()
        desc = line.split("..", 1)[1].strip()
        if any(k in desc.lower() for k in ("text:", "zip ", "png ", "jpeg", "elf ", "pdf ", "gzip", "zlib")):
            os.makedirs(extract_dir, exist_ok=True)
            safe_ch = re.sub(r"[^a-zA-Z0-9_-]", "_", channel)
            out_file = os.path.join(extract_dir, f"{safe_ch}.bin")
            ex = run_cmd(["zsteg", "-E", channel, path], timeout=15)
            if ex.returncode == 0 and ex.stdout:
                with open(out_file, "wb") as f:
                    f.write(ex.stdout.encode("latin-1", errors="ignore"))
                extracted += 1
                is_file = any(k in desc.lower() for k in ("zip ", "png ", "jpeg", "elf ", "pdf ", "gzip"))
                ctx.register_artifact(out_file, kind="extracted", source=f"zsteg:{channel}", queue_for_recursion=is_file)
                if extracted >= 6:
                    break


def run_steghide(ctx: NodeContext) -> None:
    """Smart steghide/stegseek hunter using empty pass, harvested metadata/strings, and optional rockyou."""
    path = ctx.node.info.path
    extract_dir = os.path.join(ctx.node.work_dir, "steghide_extracted")

    # 1. Try steghide with harvested password candidates (empty first)
    if find_tool("steghide"):
        tried: List[str] = []
        candidates = list(ctx.scanner.password_candidates[:60])
        for pwd in candidates:
            tried.append(pwd if pwd else "<empty>")
            os.makedirs(extract_dir, exist_ok=True)
            res = run_cmd(["steghide", "extract", "-sf", path, "-p", pwd, "-f"], timeout=10, cwd=extract_dir)
            if res.returncode == 0:
                report = f"Steghide extraction SUCCEEDED!\nPassphrase: '{pwd}'\n\n{res.stdout}\n{res.stderr}"
                ctx.write_text_artifact("steghide_report.txt", report, source="steghide")
                ctx.add_finding(
                    Finding(
                        kind="secret",
                        title="Steghide Payload Extracted",
                        value=f"Passphrase: '{pwd}'",
                        source="steghide",
                        severity="high",
                    )
                )
                for fname in sorted(os.listdir(extract_dir)):
                    fpath = os.path.join(extract_dir, fname)
                    if os.path.isfile(fpath):
                        ctx.register_artifact(fpath, kind="extracted", source="steghide", queue_for_recursion=True)
                return

        ctx.write_text_artifact(
            "steghide_report.txt",
            f"Steghide tried {len(tried)} candidate passphrase(s) without success.\nCandidates: {', '.join(tried[:30])}",
            source="steghide",
        )

    # 2. If stegseek + wordlist are available, run a fast time-bounded crack
    wordlist = ctx.config.wordlist or find_default_wordlist()
    if find_tool("stegseek") and wordlist and ctx.node.info.subtype in ("jpeg", "bmp", "wav", "au"):
        os.makedirs(extract_dir, exist_ok=True)
        out_file = os.path.join(extract_dir, "stegseek_out.bin")
        res = run_cmd(["stegseek", "--crack", path, wordlist, out_file], timeout=ctx.config.crack_timeout)
        if res.returncode == 0 and os.path.isfile(out_file) and os.path.getsize(out_file) > 0:
            ctx.add_finding(
                Finding(
                    kind="secret",
                    title="Stegseek Cracked Steghide Payload",
                    value=(res.stdout + "\n" + res.stderr).strip()[:400],
                    source="stegseek",
                    severity="critical",
                )
            )
            ctx.register_artifact(out_file, kind="extracted", source="stegseek", queue_for_recursion=True)


def run_gif_analysis(ctx: NodeContext) -> None:
    """Analyze GIF frame delays (delay-encoded stego!) and extract frames."""
    path = ctx.node.info.path
    with open(path, "rb") as f:
        data = f.read()

    # Parse Graphic Control Extension blocks (0x21 0xF9 0x04) for frame delays (centiseconds)
    delays: List[int] = []
    idx = 0
    while True:
        pos = data.find(b"\x21\xf9\x04", idx)
        if pos == -1 or pos + 7 > len(data):
            break
        delay = struct.unpack("<H", data[pos + 4 : pos + 6])[0]
        delays.append(delay)
        idx = pos + 7

    if delays:
        unique_delays = sorted(set(delays))
        summary = f"GIF frames (GCE blocks): {len(delays)}\nUnique delays (1/100s): {unique_delays}\nSequence: {delays[:120]}"
        # Check if delays look like ASCII codes!
        if len(delays) >= 6 and all(32 <= d <= 126 for d in delays):
            ascii_msg = "".join(chr(d) for d in delays)
            summary += f"\n\n[!] ASCII interpretation of delays: {ascii_msg}"
            ctx.add_finding(
                Finding(
                    kind="decoded",
                    title="GIF Frame Delays Decode to Printable ASCII",
                    value=ascii_msg,
                    source="gif_delays",
                    severity="high",
                )
            )
            ctx.scan_and_record(ascii_msg, source="gif_delays")
        elif len(unique_delays) == 2 and len(delays) >= 16:
            # Binary encoding in two distinct delays
            lo, hi = unique_delays[0], unique_delays[1]
            bits = "".join("0" if d == lo else "1" for d in delays)
            summary += f"\n\n[*] 2-state binary delay sequence: {bits}"
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title="GIF Uses Exactly 2 Frame Delays (Possible Binary Stego)",
                    value=bits[:160],
                    source="gif_delays",
                    severity="medium",
                )
            )
        ctx.write_text_artifact("gif_delays.txt", summary, source="gif_analysis")

    # Extract up to 24 frames with ffmpeg
    if find_tool("ffmpeg"):
        frames_dir = os.path.join(ctx.node.work_dir, "gif_frames")
        os.makedirs(frames_dir, exist_ok=True)
        run_cmd(
            ["ffmpeg", "-y", "-v", "error", "-i", path, "-vframes", "24", os.path.join(frames_dir, "frame_%03d.png")],
            timeout=20,
        )
        gif_frame_targets = []
        for fname in sorted(os.listdir(frames_dir))[:10]:
            fpath = os.path.join(frames_dir, fname)
            ctx.register_artifact(fpath, kind="image", source="gif_frames")
            gif_frame_targets.append((f"gif:{fname}", fpath))
        if gif_frame_targets:
            from ctf_triage.handlers.vision import run_ocr_on_images, scan_qr_codes

            scan_qr_codes(ctx, gif_frame_targets, include_ctf_variants=True)
            if ctx.config.deep_ocr:
                run_ocr_on_images(ctx, gif_frame_targets, include_inverted=True)


def _detect_visual_morse(rgba: bytes, width: int, height: int, ctx: NodeContext) -> None:
    """Scan top/bottom border rows for 1-pixel monochrome Morse code."""
    try:
        import numpy as np  # type: ignore
    except ImportError:
        return

    arr = np.frombuffer(rgba, dtype=np.uint8).reshape((height, width, 4))
    gray = arr[:, :, :3].mean(axis=2)

    rows_to_check = [0, 1, height - 2, height - 1]
    for r in rows_to_check:
        if r < 0 or r >= height:
            continue
        row = gray[r]
        # Require high-contrast binary-like row
        if row.max() - row.min() < 150:
            continue
        binary = (row > 127).astype(np.uint8)
        # Run-length encode
        runs: List[Tuple[int, int]] = []
        cur = int(binary[0])
        cnt = 1
        for px in binary[1:]:
            val = int(px)
            if val == cur:
                cnt += 1
            else:
                runs.append((cur, cnt))
                cur = val
                cnt = 1
        runs.append((cur, cnt))

        if len(runs) < 12:
            continue

        # Try both foreground polarities (1=signal or 0=signal)
        for fg in (1, 0):
            fg_lens = [c for v, c in runs if v == fg]
            if not fg_lens:
                continue
            unit = min(fg_lens)
            if unit <= 0 or unit > 8:
                continue
            morse_chars: List[str] = []
            cur_sym = ""
            for v, c in runs:
                ratio = c / unit
                if v == fg:
                    if 0.6 <= ratio <= 1.6:
                        cur_sym += "."
                    elif 2.2 <= ratio <= 4.0:
                        cur_sym += "-"
                else:
                    if ratio >= 5.5:
                        if cur_sym:
                            morse_chars.append(MORSE_TABLE.get(cur_sym, "?"))
                            cur_sym = ""
                        morse_chars.append(" ")
                    elif ratio >= 2.2:
                        if cur_sym:
                            morse_chars.append(MORSE_TABLE.get(cur_sym, "?"))
                            cur_sym = ""
            if cur_sym:
                morse_chars.append(MORSE_TABLE.get(cur_sym, "?"))

            decoded = "".join(morse_chars).strip()
            alnum = sum(1 for ch in decoded if ch.isalnum())
            if alnum >= 6 and decoded.count("?") / max(1, len(decoded)) < 0.2:
                ctx.add_finding(
                    Finding(
                        kind="decoded",
                        title=f"Visual 1D Morse Detected (row {r})",
                        value=decoded,
                        source="visual_morse",
                        severity="high",
                    )
                )
                ctx.scan_and_record(decoded, source="visual_morse")
                return


def run_visual_analysis(ctx: NodeContext) -> None:
    """Run OCR + CTF-hardened QR reader, generate RGBA 0-7 bit-planes + Invert, detect visual Morse."""
    from ctf_triage.handlers.vision import run_ocr_on_images, scan_qr_codes

    # Prefer repaired image if PNG/JPEG integrity step produced one
    target_path = ctx.node.info.path
    target_label = "original"
    for fixed_name in ("fixed_dimensions.png", "fixed_dimensions.jpg"):
        cand = os.path.join(ctx.node.work_dir, fixed_name)
        if os.path.isfile(cand):
            target_path = cand
            target_label = fixed_name
            break

    # 1. Run OCR (original + inverted) and CTF-hardened QR scan (direct + padded + inverted+padded)
    run_ocr_on_images(ctx, [(target_label, target_path)], include_inverted=True)
    scan_qr_codes(ctx, [(target_label, target_path)], include_ctf_variants=True)

    if ctx.config.skip_bitplanes:
        return

    loaded = _load_image_rgba(target_path)
    if loaded is None:
        ctx.add_note("Could not decode image pixels (install Pillow or ffmpeg for bit-planes).")
        return

    rgba, width, height = loaded
    _detect_visual_morse(rgba, width, height, ctx)

    try:
        import numpy as np  # type: ignore
    except ImportError:
        ctx.add_note("numpy not installed; skipping bit-plane generation.")
        return

    arr = np.frombuffer(rgba, dtype=np.uint8).reshape((height, width, 4))
    planes_dir = os.path.join(ctx.node.work_dir, "bit_planes")
    os.makedirs(planes_dir, exist_ok=True)

    # Downscale if gigantic so bit-planes stay snappy and lightweight
    max_dim = 1200
    step = max(1, max(width, height) // max_dim)
    if step > 1:
        arr_view = arr[::step, ::step, :]
    else:
        arr_view = arr
    vh, vw, _ = arr_view.shape

    # 2. Inverted RGB plane
    inv_rgb = (255 - arr_view[:, :, :3]).astype(np.uint8)
    inv_path = os.path.join(planes_dir, "invert_rgb.png")
    _write_png_rgb(inv_path, inv_rgb.tobytes(), vw, vh)
    ctx.register_artifact(inv_path, kind="bitplane", source="bit_planes")

    # 3. Check whether Alpha channel actually varies
    alpha = arr_view[:, :, 3]
    has_alpha_variation = int(alpha.min()) != int(alpha.max())
    channels = [("red", 0), ("green", 1), ("blue", 2)]
    if has_alpha_variation:
        channels.append(("alpha", 3))

    # 4. Generate Bit 0..7 for each channel and collect them for QR (always) & OCR (--deep-ocr)
    plane_targets: List[Tuple[str, str]] = []
    for ch_name, ch_idx in channels:
        ch_data = arr_view[:, :, ch_idx]
        for bit in range(8):
            plane = (((ch_data >> bit) & 1) * 255).astype(np.uint8)
            out_path = os.path.join(planes_dir, f"{ch_name}_bit{bit}.png")
            _write_png_gray(out_path, plane.tobytes(), vw, vh)
            ctx.register_artifact(out_path, kind="bitplane", source="bit_planes")
            plane_targets.append((f"{ch_name}_bit{bit}", out_path))

    # Scan all 0-7 bit-planes for hidden QR codes (including inverted/padded variants)
    scan_qr_codes(ctx, plane_targets, include_ctf_variants=True)
    if ctx.config.deep_ocr:
        run_ocr_on_images(ctx, plane_targets, include_inverted=False)
