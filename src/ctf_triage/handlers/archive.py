"""Archive handler: ZIP/TAR/GZIP/BZIP2/XZ/7z/RAR extraction, comments, smart password cracking."""

from __future__ import annotations

import bz2
import gzip
import lzma
import os
import shutil
import tarfile
import time
import zipfile
from typing import List, Optional

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import find_default_wordlist, find_tool, run_cmd

MAX_EXTRACT_FILES = 20
MAX_EXTRACT_BYTES = 50 * 1024 * 1024  # 50 MB zip-bomb guard


def _safe_extract_zip(zf: zipfile.ZipFile, dest_dir: str, pwd: Optional[bytes] = None) -> List[str]:
    extracted: List[str] = []
    total_bytes = 0
    dest_abs = os.path.abspath(dest_dir)

    for member in zf.infolist()[:MAX_EXTRACT_FILES]:
        if member.is_dir():
            continue
        if member.file_size > MAX_EXTRACT_BYTES or total_bytes + member.file_size > MAX_EXTRACT_BYTES:
            continue
        # Zip-slip protection
        safe_rel = os.path.normpath(member.filename).lstrip("/\\")
        if safe_rel.startswith(".."):
            continue
        out_path = os.path.abspath(os.path.join(dest_abs, safe_rel))
        if not out_path.startswith(dest_abs + os.sep):
            continue
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with zf.open(member, "r", pwd=pwd) as src, open(out_path, "wb") as dst:
            shutil.copyfileobj(src, dst)
        total_bytes += os.path.getsize(out_path)
        extracted.append(out_path)
    return extracted


def _crack_zip_password(ctx: NodeContext, path: str) -> Optional[str]:
    """Attempt smart candidates first, then time-bounded wordlist cracking."""
    # 1. Harvested candidates (empty, filename, metadata, strings, --password)
    with zipfile.ZipFile(path, "r") as zf:
        first_file = next((m for m in zf.infolist() if not m.is_dir()), None)
        if not first_file:
            return None

        for cand in ctx.scanner.password_candidates[:120]:
            try:
                with zf.open(first_file, "r", pwd=cand.encode("utf-8")) as f:
                    f.read(32)
                return cand
            except Exception:
                continue

        # 2. Time-bounded wordlist pass (rockyou.txt or user-provided)
        wordlist = ctx.config.wordlist or find_default_wordlist()
        if wordlist and os.path.isfile(wordlist):
            # Try fcrackzip if installed (much faster than Python zipfile loop)
            if find_tool("fcrackzip"):
                res = run_cmd(
                    ["fcrackzip", "-u", "-D", "-p", wordlist, path],
                    timeout=ctx.config.crack_timeout,
                )
                if "PASSWORD FOUND" in res.stdout:
                    for line in res.stdout.splitlines():
                        if "pw ==" in line:
                            return line.split("pw ==", 1)[1].strip()

            # Pure-Python time-bounded fallback (first ~15s of rockyou)
            deadline = time.monotonic() + min(ctx.config.crack_timeout, 12)
            try:
                with open(wordlist, "rb") as wl:
                    for raw_line in wl:
                        if time.monotonic() > deadline:
                            break
                        pwd = raw_line.strip()
                        if not pwd:
                            continue
                        try:
                            with zf.open(first_file, "r", pwd=pwd) as f:
                                f.read(32)
                            return pwd.decode("utf-8", errors="replace")
                        except Exception:
                            continue
            except OSError:
                pass
    return None


def _handle_zip(ctx: NodeContext) -> None:
    path = ctx.node.info.path
    extract_dir = os.path.join(ctx.node.work_dir, "zip_extracted")
    os.makedirs(extract_dir, exist_ok=True)

    try:
        with zipfile.ZipFile(path, "r") as zf:
            lines = []
            if zf.comment:
                comment_txt = zf.comment.decode("utf-8", errors="replace")
                lines.append(f"ZIP Comment: {comment_txt}")
                ctx.add_finding(
                    Finding(
                        kind="hint",
                        title="ZIP Archive Comment Found",
                        value=comment_txt[:300],
                        source="zip_comment",
                        severity="medium",
                    )
                )
                ctx.scan_and_record(comment_txt, source="zip_comment")

            encrypted = False
            for info in zf.infolist():
                is_enc = bool(info.flag_bits & 0x1)
                if is_enc:
                    encrypted = True
                lines.append(
                    f"{'[ENC] ' if is_enc else ''}{info.filename} "
                    f"(size={info.file_size}, compressed={info.compress_size})"
                )
            ctx.write_text_artifact("archive_listing.txt", "\n".join(lines), source="zip")

            pwd_bytes: Optional[bytes] = None
            if encrypted:
                cracked = _crack_zip_password(ctx, path)
                if cracked is not None:
                    pwd_bytes = cracked.encode("utf-8")
                    ctx.add_finding(
                        Finding(
                            kind="secret",
                            title="Encrypted ZIP Cracked!",
                            value=f"Password: '{cracked}'",
                            source="zip_crack",
                            severity="critical",
                        )
                    )
                else:
                    ctx.add_finding(
                        Finding(
                            kind="anomaly",
                            title="Password-Protected ZIP Archive (Not Cracked)",
                            value="Try: zip2john <file> > hash && john --wordlist=rockyou.txt hash",
                            source="zip",
                            severity="high",
                        )
                    )
                    return

            files = _safe_extract_zip(zf, extract_dir, pwd=pwd_bytes)
            for fpath in files:
                ctx.register_artifact(fpath, kind="extracted", source="zip", queue_for_recursion=True)
    except Exception as exc:
        ctx.add_note(f"ZIP handling error: {exc}")


def _handle_single_stream(ctx: NodeContext, sub: str) -> None:
    """Decompress gzip / bzip2 / xz single-file streams."""
    path = ctx.node.info.path
    out_name = os.path.splitext(ctx.node.info.name)[0] + ".decompressed"
    out_path = os.path.join(ctx.node.work_dir, out_name)

    opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}.get(sub)
    if opener is None:
        return

    try:
        with opener(path, "rb") as src, open(out_path, "wb") as dst:
            data = src.read(MAX_EXTRACT_BYTES)
            dst.write(data)
        if os.path.getsize(out_path) > 0:
            ctx.register_artifact(out_path, kind="extracted", source=sub, queue_for_recursion=True)
    except Exception as exc:
        ctx.add_note(f"{sub} decompression error: {exc}")


def _handle_tar(ctx: NodeContext) -> None:
    path = ctx.node.info.path
    extract_dir = os.path.join(ctx.node.work_dir, "tar_extracted")
    os.makedirs(extract_dir, exist_ok=True)
    dest_abs = os.path.abspath(extract_dir)
    try:
        with tarfile.open(path, "r:*") as tf:
            members = [m for m in tf.getmembers()[:MAX_EXTRACT_FILES] if m.isfile() and m.size <= MAX_EXTRACT_BYTES]
            ctx.write_text_artifact("archive_listing.txt", "\n".join(f"{m.name} ({m.size}B)" for m in members), source="tar")
            for m in members:
                safe_rel = os.path.normpath(m.name).lstrip("/\\")
                if safe_rel.startswith(".."):
                    continue
                out_path = os.path.abspath(os.path.join(dest_abs, safe_rel))
                if not out_path.startswith(dest_abs + os.sep):
                    continue
                os.makedirs(os.path.dirname(out_path), exist_ok=True)
                src = tf.extractfile(m)
                if src:
                    with src, open(out_path, "wb") as dst:
                        shutil.copyfileobj(src, dst)
                    ctx.register_artifact(out_path, kind="extracted", source="tar", queue_for_recursion=True)
    except Exception as exc:
        ctx.add_note(f"TAR handling error: {exc}")


def _handle_7z_or_rar(ctx: NodeContext) -> None:
    path = ctx.node.info.path
    if not find_tool("7z"):
        ctx.add_note("7z not installed; skipping 7z/RAR extraction.")
        return

    extract_dir = os.path.join(ctx.node.work_dir, "7z_extracted")
    os.makedirs(extract_dir, exist_ok=True)
    listing = run_cmd(["7z", "l", path], timeout=20)
    if listing.stdout:
        ctx.write_text_artifact("archive_listing.txt", listing.stdout, source="7z")

    # Try harvested candidates (empty first)
    for pwd in ctx.scanner.password_candidates[:30]:
        res = run_cmd(["7z", "x", "-y", f"-p{pwd}", f"-o{extract_dir}", path], timeout=20)
        if res.returncode == 0:
            if pwd:
                ctx.add_finding(
                    Finding(
                        kind="secret",
                        title="Encrypted 7z/RAR Archive Cracked",
                        value=f"Password: '{pwd}'",
                        source="7z",
                        severity="critical",
                    )
                )
            count = 0
            for root, _, files in os.walk(extract_dir):
                for fname in sorted(files):
                    fpath = os.path.join(root, fname)
                    if os.path.isfile(fpath):
                        ctx.register_artifact(fpath, kind="extracted", source="7z", queue_for_recursion=True)
                        count += 1
                        if count >= MAX_EXTRACT_FILES:
                            return
            return

    ctx.add_finding(
        Finding(
            kind="anomaly",
            title="Encrypted or Unreadable 7z/RAR Archive",
            value="Could not extract with default/harvested passwords.",
            source="7z",
            severity="high",
        )
    )


def run_archive_analysis(ctx: NodeContext) -> None:
    sub = ctx.node.info.subtype
    if sub in ("zip", "apk"):
        _handle_zip(ctx)
    elif sub == "tar":
        _handle_tar(ctx)
    elif sub in ("gzip", "bzip2", "xz"):
        # Check if it's a tar.gz / tar.bz2 / tar.xz first
        if tarfile.is_tarfile(ctx.node.info.path):
            _handle_tar(ctx)
        else:
            _handle_single_stream(ctx, sub)
    elif sub in ("7z", "rar"):
        _handle_7z_or_rar(ctx)
