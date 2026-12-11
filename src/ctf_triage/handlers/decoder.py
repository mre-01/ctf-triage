"""Multi-layer Mini-CyberChef decoder: Base64, Base32, Base85, Hex, Binary, URL, ROT13, Caesar, Atbash, Morse, Reverse."""

from __future__ import annotations

import base64
import codecs
import os
import re
import string
import urllib.parse
from typing import List, Optional, Set, Tuple

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding

CARVE_MAGICS = [
    (b"PK\x03\x04", ".zip"),
    (b"\x89PNG\r\n\x1a\n", ".png"),
    (b"\xff\xd8\xff", ".jpg"),
    (b"%PDF-", ".pdf"),
    (b"\x7fELF", ".elf"),
    (b"\x1f\x8b\x08", ".gz"),
    (b"7z\xbc\xaf\x27\x1c", ".7z"),
]

MORSE_MAP = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3",
    "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8",
    "----.": "9",
}

B64_RE = re.compile(r"^[A-Za-z0-9+/\-_]{8,}={0,2}$")
B32_RE = re.compile(r"^[A-Z2-7]{8,}={0,6}$")
HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{10,}$")
BIN_RE = re.compile(r"^(?:[01]{8}[\s,]*){4,}$")
MORSE_RE = re.compile(r"^[.\-\s/]{10,}$")


def _is_readable(text: str) -> bool:
    if not text or len(text.strip()) < 4:
        return False
    printable = set(string.printable)
    good = sum(1 for c in text if c in printable and c not in "\x0b\x0c")
    if good / len(text) < 0.92:
        return False
    alnum = sum(1 for c in text if c.isalnum())
    if alnum < 4:
        return False
    if len(set(text)) <= 2 and len(text) > 8:
        return False
    return True


def _decode_single_step(text: str) -> List[Tuple[str, bytes, Optional[str]]]:
    """Return list of (method, raw_bytes, decoded_str_or_None) for one decoding layer."""
    results: List[Tuple[str, bytes, Optional[str]]] = []
    s = text.strip()
    if not s:
        return results

    # 1. Binary (8-bit groups)
    if BIN_RE.match(s):
        bits = re.sub(r"[^01]", "", s)
        if len(bits) % 8 == 0 and len(bits) >= 32:
            raw = bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))
            results.append(("binary", raw, raw.decode("utf-8", errors="ignore")))

    # 2. Hex
    compact_hex = re.sub(r"\s+", "", s)
    if HEX_RE.match(compact_hex):
        h = compact_hex[2:] if compact_hex.lower().startswith("0x") else compact_hex
        if len(h) % 2 == 0:
            try:
                raw = bytes.fromhex(h)
                results.append(("hex", raw, raw.decode("utf-8", errors="ignore")))
            except Exception:
                pass

    # 3. Base64 (standard + urlsafe)
    if B64_RE.match(s) and not re.fullmatch(r"[0-9a-fA-F]+", s):
        if s.endswith("=") or not (s.isalpha() or s.isdigit()):
            padded = s + "=" * ((4 - len(s) % 4) % 4)
            try:
                raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=False)
                if raw:
                    results.append(("base64", raw, raw.decode("utf-8", errors="ignore")))
            except Exception:
                pass

    # 4. Base32
    if B32_RE.match(s.upper()) and len(s) >= 12 and not s.isdigit():
        padded = s.upper() + "=" * ((8 - len(s) % 8) % 8)
        try:
            raw = base64.b32decode(padded, casefold=True)
            if raw:
                results.append(("base32", raw, raw.decode("utf-8", errors="ignore")))
        except Exception:
            pass

    # 5. URL percent-decoding
    if "%" in s and re.search(r"%[0-9a-fA-F]{2}", s):
        dec = urllib.parse.unquote(s)
        if dec != s:
            results.append(("url", dec.encode("utf-8"), dec))

    # 6. Morse text
    if MORSE_RE.match(s):
        words = re.split(r"\s*/\s*|\s{3,}", s)
        decoded_words = []
        for w in words:
            chars = [MORSE_MAP.get(tok, "") for tok in w.split()]
            decoded_words.append("".join(chars))
        dec = " ".join(w for w in decoded_words if w).strip()
        if len(dec) >= 4:
            results.append(("morse", dec.encode("utf-8"), dec))

    return results


def _try_ciphers_for_flag(text: str, ctx: NodeContext, source: str) -> List[Tuple[str, str]]:
    """Run ROT13, Caesar (1-25), Atbash, and Reverse looking specifically for flag patterns."""
    hits: List[Tuple[str, str]] = []
    if len(text) > 1000:
        return hits

    # Reverse
    rev = text[::-1]
    if ctx.scanner.flag_re.search(rev):
        hits.append(("reverse", rev))

    # ROT13
    rot13 = codecs.decode(text, "rot_13")
    if ctx.scanner.flag_re.search(rot13):
        hits.append(("rot13", rot13))

    # Reverse + ROT13 (classic multi-step CTF trick)
    rev_rot13 = codecs.decode(rev, "rot_13")
    if ctx.scanner.flag_re.search(rev_rot13):
        hits.append(("reverse -> rot13", rev_rot13))

    # Atbash
    atbash_tbl = str.maketrans(
        string.ascii_lowercase + string.ascii_uppercase,
        string.ascii_lowercase[::-1] + string.ascii_uppercase[::-1],
    )
    atb = text.translate(atbash_tbl)
    if ctx.scanner.flag_re.search(atb):
        hits.append(("atbash", atb))

    # Caesar brute-force (all shifts except 0 and 13)
    if ("{" in text and "}" in text) or ("(" in text and ")" in text):
        for candidate_src, tag_prefix in ((text, ""), (rev, "reverse -> ")):
            for shift in range(1, 26):
                if shift == 13:
                    continue
                shifted = []
                for ch in candidate_src:
                    if "a" <= ch <= "z":
                        shifted.append(chr((ord(ch) - 97 + shift) % 26 + 97))
                    elif "A" <= ch <= "Z":
                        shifted.append(chr((ord(ch) - 65 + shift) % 26 + 65))
                    else:
                        shifted.append(ch)
                cand = "".join(shifted)
                if ctx.scanner.flag_re.search(cand):
                    hits.append((f"{tag_prefix}caesar(+{shift})", cand))
                    return hits

    return hits


def run_decode_wizard(ctx: NodeContext) -> None:
    """Multi-layer (up to 3 layers) decoding over text files, strings, and tool outputs."""
    candidates: List[Tuple[str, str]] = []
    seen: Set[str] = set()

    def add_cand(src: str, txt: str) -> None:
        t = txt.strip()
        if 6 <= len(t) <= 8000 and t not in seen:
            seen.add(t)
            candidates.append((src, t))

    # 1. If the node itself is a small text file, inspect whole content + lines
    if ctx.node.info.category == "text" and ctx.node.info.size <= 200_000:
        try:
            with open(ctx.node.info.path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            add_cand("file_content", content)
            for ln in content.splitlines()[:300]:
                add_cand("file_line", ln)
        except OSError:
            pass

    # 2. Pull candidate lines from strings, exiftool, zsteg, OCR, and QR outputs
    for tool_name in ("strings", "exiftool", "zsteg", "ocr", "qr"):
        out = ctx.node.tool_outputs.get(tool_name, "")
        if not out:
            continue
        for ln in out.splitlines()[:600]:
            w = ln.strip()
            if 8 <= len(w) <= 2000:
                add_cand(tool_name, w)
                # Also extract embedded base64/hex tokens from key: value lines
                for m in re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", w):
                    add_cand(tool_name, m)

    decoded_log: List[str] = []
    decoded_files_dir = os.path.join(ctx.node.work_dir, "decoded_files")
    carved_count = 0

    for src, initial_text in candidates[:400]:
        # Check classic ciphers directly on candidate
        for method, dec in _try_ciphers_for_flag(initial_text, ctx, src):
            decoded_log.append(f"[{src}] {method}: {dec[:300]}")
            ctx.add_finding(
                Finding(
                    kind="decoded",
                    title=f"Cipher Decoded ({method})",
                    value=dec[:240],
                    source=f"decoder:{method}",
                    severity="high",
                )
            )
            ctx.scan_and_record(dec, source=f"decoder:{method}")

        # BFS up to 3 encoding layers (e.g., hex -> base64 -> base32)
        frontier: List[Tuple[str, str, int]] = [(initial_text, "", 0)]
        local_seen: Set[str] = {initial_text}

        while frontier:
            cur_text, chain, depth = frontier.pop(0)
            if depth >= 3:
                continue
            for method, raw, dec_str in _decode_single_step(cur_text):
                next_chain = f"{chain} -> {method}" if chain else method

                # Check if decoded raw bytes are an embedded file!
                carved = False
                for magic, ext in CARVE_MAGICS:
                    if raw.startswith(magic) and carved_count < 6:
                        os.makedirs(decoded_files_dir, exist_ok=True)
                        carved_count += 1
                        out_path = os.path.join(decoded_files_dir, f"decoded_{carved_count}_{method}{ext}")
                        with open(out_path, "wb") as f:
                            f.write(raw)
                        ctx.register_artifact(out_path, kind="decoded", source=f"decoder:{next_chain}", queue_for_recursion=True)
                        ctx.add_finding(
                            Finding(
                                kind="decoded",
                                title=f"Carved Embedded File via {next_chain}",
                                value=f"Saved {os.path.basename(out_path)} ({len(raw)}B) and queued for recursion",
                                source=f"decoder:{next_chain}",
                                severity="high",
                            )
                        )
                        decoded_log.append(f"[{src}] {next_chain} -> FILE {os.path.basename(out_path)} ({len(raw)}B)")
                        carved = True
                        break
                if carved:
                    continue

                if dec_str and _is_readable(dec_str):
                    clean_dec = dec_str.strip()
                    if clean_dec not in local_seen:
                        local_seen.add(clean_dec)
                        flags = ctx.scanner.scan_text(clean_dec, source=f"decoder:{next_chain}", include_secondary=False)
                        if flags:
                            ctx.add_findings(flags)
                            ctx.add_finding(
                                Finding(
                                    kind="decoded",
                                    title=f"Flag Decoded via {next_chain}",
                                    value=clean_dec[:240],
                                    source=f"decoder:{next_chain}",
                                    severity="critical",
                                )
                            )
                            decoded_log.append(f"[{src}] {next_chain}: {clean_dec[:400]}")
                        else:
                            # Also test classic ciphers (reverse, rot13, reverse->rot13, caesar) on every decoded layer!
                            cipher_hits = _try_ciphers_for_flag(clean_dec, ctx, src)
                            for c_method, c_dec in cipher_hits:
                                full_chain = f"{next_chain} -> {c_method}"
                                decoded_log.append(f"[{src}] {full_chain}: {c_dec[:400]}")
                                ctx.add_finding(
                                    Finding(
                                        kind="decoded",
                                        title=f"Flag Decoded via {full_chain}",
                                        value=c_dec[:240],
                                        source=f"decoder:{full_chain}",
                                        severity="critical",
                                    )
                                )
                                ctx.scan_and_record(c_dec, source=f"decoder:{full_chain}", include_secondary=False)

                            if not cipher_hits and len(decoded_log) < 40 and (
                                src in ("file_content", "file_line", "qr", "ocr")
                                or depth >= 1
                                or " " in clean_dec
                                or "http" in clean_dec.lower()
                                or "{" in clean_dec
                                or "(" in clean_dec
                            ):
                                decoded_log.append(f"[{src}] {next_chain}: {clean_dec[:300]}")
                                ctx.add_finding(
                                    Finding(
                                        kind="decoded",
                                        title=f"Decoded Text ({next_chain})",
                                        value=clean_dec[:240],
                                        source=f"decoder:{next_chain}",
                                        severity="medium",
                                    )
                                )
                        frontier.append((clean_dec, next_chain, depth + 1))

    if decoded_log:
        ctx.write_text_artifact("decode_wizard_report.txt", "\n".join(decoded_log), source="decoder")
