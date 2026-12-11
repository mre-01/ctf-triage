"""File identification driven by Linux `file` + magic bytes + Shannon entropy."""

from __future__ import annotations

import hashlib
import math
import os
import zipfile
from typing import Optional, Tuple

from ctf_triage.core.models import FileInfo
from ctf_triage.core.runner import run_cmd

# Ordered list of (magic_bytes, offset, category, subtype)
MAGIC_SIGNATURES: list[Tuple[bytes, int, str, str]] = [
    (b"\x89PNG\r\n\x1a\n", 0, "image", "png"),
    (b"\xff\xd8\xff", 0, "image", "jpeg"),
    (b"GIF87a", 0, "image", "gif"),
    (b"GIF89a", 0, "image", "gif"),
    (b"BM", 0, "image", "bmp"),
    (b"RIFF", 0, "riff", "riff"),  # refined below (wav/webp/avi)
    (b"fLaC", 0, "audio", "flac"),
    (b"OggS", 0, "audio", "ogg"),
    (b"ID3", 0, "audio", "mp3"),
    (b"%PDF-", 0, "document", "pdf"),
    (b"\x7fELF", 0, "binary", "elf"),
    (b"MZ", 0, "binary", "pe"),
    (b"\xca\xfe\xba\xbe", 0, "binary", "macho"),
    (b"\xcf\xfa\xed\xfe", 0, "binary", "macho"),
    (b"\xd4\xc3\xb2\xa1", 0, "network", "pcap"),
    (b"\xa1\xb2\xc3\xd4", 0, "network", "pcap"),
    (b"\x0a\x0d\x0d\x0a", 0, "network", "pcapng"),
    (b"PK\x03\x04", 0, "archive", "zip"),
    (b"PK\x05\x06", 0, "archive", "zip"),
    (b"\x1f\x8b\x08", 0, "archive", "gzip"),
    (b"BZh", 0, "archive", "bzip2"),
    (b"\xfd7zXZ\x00", 0, "archive", "xz"),
    (b"7z\xbc\xaf\x27\x1c", 0, "archive", "7z"),
    (b"Rar!\x1a\x07", 0, "archive", "rar"),
    (b"ustar", 257, "archive", "tar"),
    (b"SQLite format 3\x00", 0, "database", "sqlite"),
    (b"\x1a\x45\xdf\xa3", 0, "video", "mkv"),
]

EXT_CATEGORY_MAP = {
    ".png": ("image", "png"),
    ".jpg": ("image", "jpeg"),
    ".jpeg": ("image", "jpeg"),
    ".gif": ("image", "gif"),
    ".bmp": ("image", "bmp"),
    ".webp": ("image", "webp"),
    ".tif": ("image", "tiff"),
    ".tiff": ("image", "tiff"),
    ".wav": ("audio", "wav"),
    ".mp3": ("audio", "mp3"),
    ".ogg": ("audio", "ogg"),
    ".flac": ("audio", "flac"),
    ".au": ("audio", "au"),
    ".mp4": ("video", "mp4"),
    ".avi": ("video", "avi"),
    ".mov": ("video", "mov"),
    ".mkv": ("video", "mkv"),
    ".zip": ("archive", "zip"),
    ".tar": ("archive", "tar"),
    ".gz": ("archive", "gzip"),
    ".tgz": ("archive", "gzip"),
    ".bz2": ("archive", "bzip2"),
    ".xz": ("archive", "xz"),
    ".7z": ("archive", "7z"),
    ".rar": ("archive", "rar"),
    ".pdf": ("document", "pdf"),
    ".docx": ("document", "docx"),
    ".xlsx": ("document", "xlsx"),
    ".pptx": ("document", "pptx"),
    ".pcap": ("network", "pcap"),
    ".pcapng": ("network", "pcapng"),
    ".cap": ("network", "pcap"),
    ".elf": ("binary", "elf"),
    ".exe": ("binary", "pe"),
    ".dll": ("binary", "pe"),
    ".txt": ("text", "text"),
    ".json": ("text", "json"),
    ".xml": ("text", "xml"),
    ".py": ("text", "text"),
    ".c": ("text", "text"),
}


def compute_sha256_and_entropy(file_path: str) -> Tuple[str, float, bytes]:
    """Compute SHA-256, Shannon entropy (bits/byte), and first 512 header bytes."""
    h = hashlib.sha256()
    counts = [0] * 256
    total = 0
    header = b""

    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            if len(header) < 512:
                header += chunk[: 512 - len(header)]
            h.update(chunk)
            total += len(chunk)
            for b in chunk:
                counts[b] += 1

    if total == 0:
        return h.hexdigest(), 0.0, header

    entropy = 0.0
    for c in counts:
        if c:
            p = c / total
            entropy -= p * math.log2(p)
    return h.hexdigest(), entropy, header


def _refine_zip_subtype(file_path: str) -> Tuple[str, str]:
    """Distinguish Office OOXML (docx/xlsx/pptx) and APK/JAR from regular ZIP."""
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            names = set(zf.namelist())
            if "[Content_Types].xml" in names:
                if any(n.startswith("word/") for n in names):
                    return "document", "docx"
                if any(n.startswith("xl/") for n in names):
                    return "document", "xlsx"
                if any(n.startswith("ppt/") for n in names):
                    return "document", "pptx"
            if "AndroidManifest.xml" in names:
                return "archive", "apk"
    except Exception:
        pass
    return "archive", "zip"


def _classify_from_magic(header: bytes, file_path: str) -> Optional[Tuple[str, str]]:
    for sig, offset, cat, sub in MAGIC_SIGNATURES:
        if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
            if cat == "riff" and len(header) >= 12:
                fourcc = header[8:12]
                if fourcc == b"WAVE":
                    return "audio", "wav"
                if fourcc == b"WEBP":
                    return "image", "webp"
                if fourcc == b"AVI ":
                    return "video", "avi"
                return "unknown", "riff"
            if sub == "zip":
                return _refine_zip_subtype(file_path)
            return cat, sub

    # MP4 / MOV ISO Base Media container (ftyp at offset 4)
    if len(header) >= 12 and header[4:8] == b"ftyp":
        return "video", "mp4"

    # Raw MP3 frame sync (0xFF 0xFB / 0xF3 / 0xF2)
    if len(header) >= 2 and header[0] == 0xFF and (header[1] & 0xE0) == 0xE0:
        return "audio", "mp3"

    return None


def _classify_from_file_output(file_desc: str, mime_type: str, file_path: str) -> Tuple[str, str]:
    desc_l = file_desc.lower()
    mime_l = mime_type.lower()

    if mime_l.startswith("image/"):
        sub = mime_l.split("/", 1)[1].replace("x-ms-", "").replace("x-", "")
        if "jpeg" in sub or "jpg" in sub:
            sub = "jpeg"
        return "image", sub
    if mime_l.startswith("audio/"):
        sub = mime_l.split("/", 1)[1].replace("x-", "")
        if "wav" in sub or "wave" in desc_l:
            sub = "wav"
        elif "mpeg" in sub:
            sub = "mp3"
        return "audio", sub
    if mime_l.startswith("video/"):
        return "video", mime_l.split("/", 1)[1].replace("x-", "")
    if "pcapng" in desc_l or "pcap-ng" in desc_l:
        return "network", "pcapng"
    if "pcap" in desc_l or "tcpdump" in desc_l:
        return "network", "pcap"
    if "elf " in desc_l or mime_l in ("application/x-executable", "application/x-sharedlib", "application/x-pie-executable"):
        return "binary", "elf"
    if "pe32" in desc_l or "ms-dos executable" in desc_l:
        return "binary", "pe"
    if "pdf" in mime_l or "pdf document" in desc_l:
        return "document", "pdf"
    if "zip" in mime_l or "zip archive" in desc_l:
        return _refine_zip_subtype(file_path)
    if any(k in desc_l for k in ("gzip", "bzip2", "xz compressed", "7-zip", "rar archive", "tar archive")):
        for key in ("gzip", "bzip2", "xz", "7-zip", "rar", "tar"):
            if key in desc_l:
                return "archive", "7z" if key == "7-zip" else key
        return "archive", "archive"
    if mime_l.startswith("text/") or "ascii text" in desc_l or "utf-8" in desc_l or "json" in mime_l or "xml" in mime_l:
        return "text", "text"

    return "unknown", "data"


def detect_file(file_path: str) -> FileInfo:
    """Identify a file using `file`, magic bytes, and Shannon entropy."""
    abs_path = os.path.abspath(file_path)
    name = os.path.basename(abs_path)
    size = os.path.getsize(abs_path)
    ext = os.path.splitext(name)[1].lower()

    sha256, entropy, header = compute_sha256_and_entropy(abs_path)
    magic_hex = header[:16].hex()

    res_desc = run_cmd(["file", "-b", abs_path], timeout=10)
    res_mime = run_cmd(["file", "-b", "--mime-type", abs_path], timeout=10)
    file_desc = res_desc.stdout.strip() if res_desc.returncode == 0 else "unknown"
    mime_type = res_mime.stdout.strip() if res_mime.returncode == 0 else "application/octet-stream"

    magic_cls = _classify_from_magic(header, abs_path)
    if magic_cls is not None:
        category, subtype = magic_cls
    else:
        category, subtype = _classify_from_file_output(file_desc, mime_type, abs_path)

    # Detect extension mismatch (classic CTF trick: challenge.png is actually a ZIP or ELF!)
    mismatch = False
    mismatch_reason = None
    if ext and ext in EXT_CATEGORY_MAP:
        expected_cat, expected_sub = EXT_CATEGORY_MAP[ext]
        if category == "unknown":
            mismatch = True
            mismatch_reason = f"Extension is '{ext}' ({expected_sub}) but `file` reports '{file_desc}' (possible corrupted header / XOR / reversed bytes)"
        elif expected_cat != category:
            mismatch = True
            mismatch_reason = f"Extension claims '{ext}' ({expected_cat}/{expected_sub}) but actual content is {category}/{subtype} (`{file_desc}`)"
        elif expected_sub != subtype and not (expected_sub == "zip" and category == "document"):
            mismatch = True
            mismatch_reason = f"Extension claims '{ext}' ({expected_sub}) but actual subtype is '{subtype}'"

    return FileInfo(
        path=abs_path,
        name=name,
        size=size,
        sha256=sha256,
        file_desc=file_desc,
        mime_type=mime_type,
        magic_hex=magic_hex,
        category=category,
        subtype=subtype,
        entropy=entropy,
        extension=ext,
        extension_mismatch=mismatch,
        mismatch_reason=mismatch_reason,
    )
