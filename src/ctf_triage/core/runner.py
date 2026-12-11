"""Safe subprocess execution, external tool discovery, and environment doctor."""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    missing_tool: bool = False


TOOL_CATALOG: List[Tuple[str, str, str]] = [
    # (binary_name, category, install_hint)
    ("file", "Core", "apt install file"),
    ("strings", "Core", "apt install binutils"),
    ("exiftool", "Metadata", "apt install libimage-exiftool-perl"),
    ("binwalk", "Carving", "apt install binwalk"),
    ("zsteg", "Image Stego", "gem install zsteg"),
    ("steghide", "Image/Audio Stego", "apt install steghide"),
    ("stegseek", "Fast Stego Crack", "github.com/RickdeJager/stegseek"),
    ("pngcheck", "PNG Integrity", "apt install pngcheck"),
    ("ffmpeg", "Audio/Video", "apt install ffmpeg"),
    ("tshark", "PCAP Network", "apt install tshark"),
    ("readelf", "ELF Binary", "apt install binutils"),
    ("objdump", "Binary", "apt install binutils"),
    ("pdfinfo", "PDF", "apt install poppler-utils"),
    ("pdftotext", "PDF", "apt install poppler-utils"),
    ("pdfimages", "PDF", "apt install poppler-utils"),
    ("unzip", "Archives", "apt install unzip"),
    ("7z", "Archives", "apt install p7zip-full"),
    ("fcrackzip", "ZIP Crack", "apt install fcrackzip"),
    ("john", "Password Crack", "apt install john"),
    ("zbarimg", "QR/Barcode", "apt install zbar-tools"),
    ("tesseract", "OCR Text", "apt install tesseract-ocr"),
]


def find_tool(name: str) -> Optional[str]:
    """Locate an executable in PATH or common Linux/Ruby/macOS directories."""
    found = shutil.which(name)
    if found:
        return found

    extra_dirs = [
        "/usr/local/bin",
        "/usr/bin",
        "/bin",
        "/opt/homebrew/bin",
        "/opt/local/bin",
        os.path.expanduser("~/.local/bin"),
    ]
    extra_dirs.extend(glob.glob(os.path.expanduser("~/.gem/ruby/*/bin")))
    extra_dirs.extend(glob.glob(os.path.expanduser("~/.local/share/gem/ruby/*/bin")))

    for directory in extra_dirs:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def find_default_wordlist() -> Optional[str]:
    """Return path to rockyou.txt if installed on the system."""
    candidates = [
        "/usr/share/wordlists/rockyou.txt",
        "/usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt",
        "/opt/wordlists/rockyou.txt",
        os.path.expanduser("~/wordlists/rockyou.txt"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def run_cmd(
    args: List[str],
    timeout: int = 45,
    cwd: Optional[str] = None,
    input_data: Optional[str] = None,
) -> CmdResult:
    """Execute a command safely with timeout and UTF-8 replacement decoding."""
    if not args:
        return CmdResult(returncode=-1, stdout="", stderr="Empty command", missing_tool=True)

    exe = find_tool(args[0]) if not os.path.isabs(args[0]) else args[0]
    if not exe or not os.path.exists(exe):
        return CmdResult(
            returncode=127,
            stdout="",
            stderr=f"Tool not found: {args[0]}",
            missing_tool=True,
        )

    cmd = [exe] + args[1:]
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            input=input_data.encode("utf-8") if input_data is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        return CmdResult(
            returncode=proc.returncode,
            stdout=proc.stdout.decode("utf-8", errors="replace"),
            stderr=proc.stderr.decode("utf-8", errors="replace"),
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CmdResult(returncode=124, stdout=out, stderr=err + "\n[TIMEOUT]", timed_out=True)
    except OSError as exc:
        return CmdResult(returncode=1, stdout="", stderr=str(exc))


def check_environment() -> Dict[str, List[Dict[str, str]]]:
    """Check installed system tools and optional Python libraries."""
    tools_status: List[Dict[str, str]] = []
    for name, category, hint in TOOL_CATALOG:
        path = find_tool(name)
        tools_status.append(
            {
                "name": name,
                "category": category,
                "status": "OK" if path else "MISSING",
                "path": path or "",
                "hint": hint,
            }
        )

    py_modules = [
        ("numpy", "Fast bit-plane & XOR/entropy math", "pip install numpy"),
        ("PIL", "Pillow image manipulation & QR/GIF", "pip install pillow"),
    ]
    py_status: List[Dict[str, str]] = []
    for mod, desc, hint in py_modules:
        try:
            __import__(mod)
            ok = True
        except ImportError:
            ok = False
        py_status.append(
            {
                "name": mod,
                "category": desc,
                "status": "OK" if ok else "MISSING",
                "path": "",
                "hint": hint,
            }
        )

    wordlist = find_default_wordlist()
    return {
        "tools": tools_status,
        "python": py_status,
        "wordlist": [
            {
                "name": "rockyou.txt",
                "category": "Password Cracking",
                "status": "OK" if wordlist else "MISSING",
                "path": wordlist or "",
                "hint": "apt install wordlists && gzip -d /usr/share/wordlists/rockyou.txt.gz",
            }
        ],
    }
