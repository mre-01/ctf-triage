"""Recovery handler when `file` reports unknown `data` or extension mismatch: header repair, XOR, reverse, carving."""

from __future__ import annotations

import os
from typing import List, Tuple

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding

KNOWN_MAGICS: List[Tuple[bytes, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", ".png", "PNG"),
    (b"\xff\xd8\xff", ".jpg", "JPEG"),
    (b"PK\x03\x04", ".zip", "ZIP"),
    (b"%PDF-", ".pdf", "PDF"),
    (b"\x7fELF", ".elf", "ELF"),
    (b"GIF89a", ".gif", "GIF"),
    (b"GIF87a", ".gif", "GIF"),
    (b"\x1f\x8b\x08", ".gz", "GZIP"),
    (b"7z\xbc\xaf\x27\x1c", ".7z", "7z"),
    (b"Rar!\x1a\x07", ".rar", "RAR"),
    (b"RIFF", ".wav", "RIFF/WAV"),
]


def _check_reversed_bytes(ctx: NodeContext, data: bytes) -> bool:
    """Check if reversing the entire byte stream produces a valid file header or flag."""
    if len(data) < 16 or len(data) > 25 * 1024 * 1024:
        return False
    rev_head = data[-16:][::-1]
    for magic, ext, label in KNOWN_MAGICS:
        if rev_head.startswith(magic):
            out_path = os.path.join(ctx.node.work_dir, f"recovered_reversed{ext}")
            with open(out_path, "wb") as f:
                f.write(data[::-1])
            ctx.register_artifact(out_path, kind="fixed", source="unknown_reverse", queue_for_recursion=True)
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title=f"Byte-Reversed {label} File Recovered!",
                    value=f"Reversing bytes produced valid {label} magic -> saved as recovered_reversed{ext}",
                    source="unknown_reverse",
                    severity="critical",
                )
            )
            return True
    return False


def _check_single_byte_xor(ctx: NodeContext, data: bytes) -> bool:
    """Test all 255 non-zero single-byte XOR keys for known file headers or highest-scoring printable/flag text."""
    head = data[:64]
    best_text_cand = None  # (score, key, text, flags)
    common_chars = set("etaoinshrdluETAOINSHRDLU 0123456789{}_-")

    for key in range(1, 256):
        xhead = bytes(b ^ key for b in head)
        # 1. Known file header match (exact)
        for magic, ext, label in KNOWN_MAGICS:
            if len(magic) >= 4 and xhead.startswith(magic):
                if len(data) <= 25 * 1024 * 1024:
                    out_path = os.path.join(ctx.node.work_dir, f"recovered_xor_0x{key:02x}{ext}")
                    with open(out_path, "wb") as f:
                        f.write(bytes(b ^ key for b in data))
                    ctx.register_artifact(out_path, kind="fixed", source=f"xor_0x{key:02x}", queue_for_recursion=True)
                    ctx.add_finding(
                        Finding(
                            kind="anomaly",
                            title=f"Single-Byte XOR (0x{key:02x}) {label} File Recovered!",
                            value=f"XOR with 0x{key:02x} revealed {label} file -> saved as recovered_xor_0x{key:02x}{ext}",
                            source="unknown_xor",
                            severity="critical",
                        )
                    )
                    return True

        # 2. Score printable ASCII text across all 255 keys and pick the best one
        if len(data) <= 200_000:
            printable = sum(1 for b in xhead if 32 <= b <= 126 or b in (9, 10, 13))
            if printable / max(1, len(xhead)) >= 0.92:
                full_x = bytes(b ^ key for b in data)
                text = full_x.decode("ascii", errors="ignore")
                flags = ctx.scanner.scan_text(text, source=f"xor_0x{key:02x}", include_secondary=False)
                sample = text[:512]
                freq_score = sum(1 for c in sample if c in common_chars) / max(1, len(sample))
                space_bonus = 0.25 if " " in sample else 0.0
                score = (10.0 if flags else 0.0) + freq_score + space_bonus
                if (flags or freq_score >= 0.65) and (best_text_cand is None or score > best_text_cand[0]):
                    best_text_cand = (score, key, text, flags)

    if best_text_cand is not None:
        _, key, text, flags = best_text_cand
        out_path = os.path.join(ctx.node.work_dir, f"recovered_xor_0x{key:02x}.txt")
        with open(out_path, "w", encoding="utf-8", errors="replace") as f:
            f.write(text)
        ctx.register_artifact(out_path, kind="decoded", source=f"xor_0x{key:02x}", preview=text[:400], queue_for_recursion=False)
        ctx.add_findings(flags)
        ctx.add_finding(
            Finding(
                kind="decoded",
                title=f"Single-Byte XOR (0x{key:02x}) Decoded Printable Text",
                value=text[:200].replace("\n", " "),
                source="unknown_xor",
                severity="critical" if flags else "high",
            )
        )
        return True
    return False


def _check_corrupted_header_repair(ctx: NodeContext, data: bytes) -> None:
    """Repair classic CTF corrupted headers (e.g., PNG with broken 8-byte magic but intact IHDR)."""
    if len(data) < 32:
        return

    # PNG with corrupted magic bytes but IHDR at offset 12
    if data[12:16] == b"IHDR" and not data.startswith(b"\x89PNG\r\n\x1a\n"):
        fixed = b"\x89PNG\r\n\x1a\n" + data[8:]
        out_path = os.path.join(ctx.node.work_dir, "repaired_header.png")
        with open(out_path, "wb") as f:
            f.write(fixed)
        ctx.register_artifact(out_path, kind="fixed", source="header_repair", queue_for_recursion=True)
        ctx.add_finding(
            Finding(
                kind="anomaly",
                title="Corrupted PNG Magic Header Repaired!",
                value="Found 'IHDR' at offset 12 with broken magic bytes -> repaired as repaired_header.png",
                source="header_repair",
                severity="critical",
            )
        )
        return

    # JPEG with corrupted SOI (first 2 bytes) but JFIF/Exif marker present near start
    if (b"JFIF\x00" in data[:20] or b"Exif\x00" in data[:20]) and not data.startswith(b"\xff\xd8\xff"):
        fixed = b"\xff\xd8\xff\xe0" + data[4:]
        out_path = os.path.join(ctx.node.work_dir, "repaired_header.jpg")
        with open(out_path, "wb") as f:
            f.write(fixed)
        ctx.register_artifact(out_path, kind="fixed", source="header_repair", queue_for_recursion=True)
        ctx.add_finding(
            Finding(
                kind="anomaly",
                title="Corrupted JPEG Magic Header Repaired!",
                value="Found JFIF/Exif marker with broken SOI bytes -> repaired as repaired_header.jpg",
                source="header_repair",
                severity="critical",
            )
        )


def _carve_embedded_magics(ctx: NodeContext, data: bytes) -> None:
    """If a file has garbage prepended before a real file signature, carve from the signature offset."""
    if len(data) < 32 or len(data) > 25 * 1024 * 1024:
        return
    # Look for strong 4+ byte signatures after offset 0 (first 64KB)
    search_window = data[:65536]
    for magic, ext, label in KNOWN_MAGICS:
        if len(magic) < 4:
            continue
        pos = search_window.find(magic, 1)
        if pos > 0:
            out_path = os.path.join(ctx.node.work_dir, f"carved_offset_0x{pos:x}{ext}")
            with open(out_path, "wb") as f:
                f.write(data[pos:])
            ctx.register_artifact(out_path, kind="extracted", source="magic_carver", queue_for_recursion=True)
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title=f"Carved {label} Signature at Offset 0x{pos:x}",
                    value=f"Skipped {pos} leading garbage bytes -> carved_offset_0x{pos:x}{ext}",
                    source="magic_carver",
                    severity="high",
                )
            )
            return


def run_unknown_recovery(ctx: NodeContext) -> None:
    """Attempt automatic recovery on unknown `data` or mismatched-extension files."""
    path = ctx.node.info.path
    if ctx.node.info.size == 0 or ctx.node.info.size > 30 * 1024 * 1024:
        return

    with open(path, "rb") as f:
        data = f.read()

    _check_corrupted_header_repair(ctx, data)
    if _check_reversed_bytes(ctx, data):
        return
    if _check_single_byte_xor(ctx, data):
        return
    if ctx.node.info.category == "unknown":
        _carve_embedded_magics(ctx, data)
