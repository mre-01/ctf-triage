"""Flag, indicator, and dynamic password candidate extraction."""

from __future__ import annotations

import os
import re
from typing import Iterable, List, Set

from ctf_triage.core.models import Finding

DEFAULT_FLAG_PREFIXES = [
    "flag",
    "ctf",
    "htb",
    "thm",
    "picoctf",
    "sibervatan",
    "tubitak",
    "metactf",
    "ductf",
    "corctf",
    "ictf",
    "uiuctf",
    "cyber",
    "hack",
    "sec",
    "key",
    "pass",
]

URL_RE = re.compile(r"https?://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s<>'\"\)\]]*)?")
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9_.+-]{2,}@[a-zA-Z0-9-]{2,}\.[a-zA-Z]{2,}\b")
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\b"
)
BASE64_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b")
INTERESTING_WORDS_RE = re.compile(
    r"\b(password|passwd|secret|passphrase|key|token|admin|root|flag|hint|cipher|decrypt|unlock)\b",
    re.IGNORECASE,
)

# Noisy URLs commonly embedded in XMP/ICC/Adobe/W3C headers
NOISE_URL_DOMAINS = (
    "ns.adobe.com",
    "www.w3.org",
    "purl.org",
    "iptc.org",
    "creativecommons.org",
    "ns.useplus.org",
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "xml.org",
    "apache.org",
)


class FlagScanner:
    """Extracts CTF flags, IOCs, and password candidates from arbitrary text."""

    def __init__(self, custom_prefixes: Iterable[str] = ()) -> None:
        prefixes = list(DEFAULT_FLAG_PREFIXES)
        for p in custom_prefixes:
            cleaned = p.strip()
            if cleaned and cleaned.lower() not in [x.lower() for x in prefixes]:
                prefixes.insert(0, cleaned)

        escaped = "|".join(re.escape(p) for p in prefixes)
        # Matches prefix{...} or prefix(...) with printable non-whitespace content
        self.flag_re = re.compile(
            rf"\b(?:{escaped})(?:\{{[^\s\{{\}}\x00-\x1f]{{2,180}}\}}|\([^\s\(\)\x00-\x1f]{{4,180}}\))",
            re.IGNORECASE,
        )
        self.generic_brace_flag_re = re.compile(
            r"\b[A-Za-z][A-Za-z0-9_-]{2,20}\{[A-Za-z0-9_!@#$%^&*()\-+=.,:;?/]{4,120}\}"
        )
        self.password_candidates: List[str] = [""]
        self._seen_passwords: Set[str] = {""}

    def add_password_candidate(self, candidate: str) -> None:
        val = candidate.strip()
        if not val or len(val) > 64 or "\n" in val or "\r" in val:
            return
        if val not in self._seen_passwords:
            self._seen_passwords.add(val)
            self.password_candidates.append(val)

    def seed_passwords_from_filename(self, file_path: str) -> None:
        base = os.path.basename(file_path)
        stem, _ = os.path.splitext(base)
        for token in [stem, stem.lower(), base, *re.split(r"[\s_\-.]+", stem)]:
            self.add_password_candidate(token)
        # Common CTF quick passphrases
        for common in ["password", "secret", "admin", "flag", "ctf", "1234", "123456", "root", "steg", "hidden"]:
            self.add_password_candidate(common)

    def harvest_passwords_from_text(self, text: str) -> None:
        """Harvest short tokens from metadata/comments/hints for smart cracking."""
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            # Key: Value pairs (ExifTool, ZIP comments, etc.)
            if ":" in line:
                key, _, val = line.partition(":")
                key_l = key.lower()
                if any(
                    k in key_l
                    for k in ("comment", "author", "artist", "title", "subject", "desc", "pass", "key", "hint", "user", "owner", "creator")
                ):
                    val = val.strip()
                    self.add_password_candidate(val)
                    for word in re.findall(r"[A-Za-z0-9_@#$!\-]{3,32}", val):
                        self.add_password_candidate(word)
            # Explicit password=xxx or pass: xxx patterns
            for m in re.finditer(r"(?:pass(?:word|phrase)?|key|secret|pin)\s*[:=]\s*['\"]?([^\s'\",;]{2,48})", line, re.IGNORECASE):
                self.add_password_candidate(m.group(1))

    def scan_text(self, text: str, source: str, include_secondary: bool = True) -> List[Finding]:
        """Scan text for flags and optionally URLs, emails, IPs, secrets."""
        findings: List[Finding] = []
        seen_vals: Set[str] = set()

        if not text:
            return findings

        # 1. Explicit CTF flags
        for m in self.flag_re.finditer(text):
            val = m.group(0)
            if val not in seen_vals:
                seen_vals.add(val)
                findings.append(
                    Finding(
                        kind="flag",
                        title="Potential CTF Flag",
                        value=val,
                        source=source,
                        severity="critical",
                    )
                )

        # 2. Generic brace flags (avoid CSS/JSON/code noise)
        for m in self.generic_brace_flag_re.finditer(text):
            val = m.group(0)
            prefix = val.split("{", 1)[0].lower()
            if prefix in ("function", "return", "struct", "class", "while", "switch", "catch", "xmlns", "style", "media", "keyframes", "font", "import"):
                continue
            if val not in seen_vals:
                seen_vals.add(val)
                findings.append(
                    Finding(
                        kind="flag",
                        title="Possible Flag Pattern",
                        value=val,
                        source=source,
                        severity="high",
                    )
                )

        if not include_secondary:
            return findings

        # 3. URLs (filtered against XMP/W3C noise)
        urls_added = 0
        for m in URL_RE.finditer(text):
            url = m.group(0).rstrip(".,;:")
            if any(noise in url.lower() for noise in NOISE_URL_DOMAINS):
                continue
            if url not in seen_vals and urls_added < 20:
                seen_vals.add(url)
                urls_added += 1
                findings.append(
                    Finding(
                        kind="url",
                        title="URL Discovered",
                        value=url,
                        source=source,
                        severity="medium",
                    )
                )

        # 4. Emails
        emails_added = 0
        for m in EMAIL_RE.finditer(text):
            em = m.group(0)
            if em not in seen_vals and emails_added < 10:
                seen_vals.add(em)
                emails_added += 1
                findings.append(
                    Finding(
                        kind="email",
                        title="Email Address",
                        value=em,
                        source=source,
                        severity="low",
                    )
                )

        # 5. Interesting lines with password/secret/hint keywords
        hints_added = 0
        for line in text.splitlines():
            s = line.strip()
            if 4 <= len(s) <= 220 and INTERESTING_WORDS_RE.search(s):
                # Skip generic exiftool labels without interesting values
                if s.lower().startswith(("exiftool", "file ", "mime ", "directory")):
                    continue
                if s not in seen_vals and hints_added < 12:
                    seen_vals.add(s)
                    hints_added += 1
                    findings.append(
                        Finding(
                            kind="hint",
                            title="Interesting Keyword",
                            value=s,
                            source=source,
                            severity="low",
                        )
                    )

        return findings
