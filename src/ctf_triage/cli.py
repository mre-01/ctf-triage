"""Command-line interface for ctf-triage."""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from datetime import datetime
from typing import List, Optional

from ctf_triage import __version__
from ctf_triage.core.engine import TriageEngine
from ctf_triage.core.models import AnalysisConfig
from ctf_triage.core.runner import check_environment
from ctf_triage.report.html_report import write_html_report
from ctf_triage.report.json_report import write_json_and_flags
from ctf_triage.report.terminal import print_banner, print_doctor, print_summary


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctftriage",
        description="File-driven, recursive, offline CTF triage & forensics automation toolkit.",
    )
    parser.add_argument("target", nargs="?", help="Target file to analyze")
    parser.add_argument("-o", "--output", help="Custom output directory (default: <name>_<timestamp>_triage)")
    parser.add_argument(
        "-f",
        "--flag-prefix",
        action="append",
        default=[],
        help="Custom CTF flag prefix to search for (repeatable, e.g. -f SiberVatan -f MYCTF)",
    )
    parser.add_argument("-p", "--password", help="Known or suspected password to try first on encrypted files/steghide")
    parser.add_argument("-w", "--wordlist", help="Custom wordlist path for time-bounded cracking (defaults to rockyou.txt if present)")
    parser.add_argument("--depth", type=int, default=4, help="Max recursive extraction depth (default: 4)")
    parser.add_argument("--max-files", type=int, default=40, help="Max total files to analyze recursively (default: 40)")
    parser.add_argument("--max-size", type=int, default=100, help="Max single file size in MB to analyze (default: 100)")
    parser.add_argument("--crack-timeout", type=int, default=15, help="Timeout in seconds for password cracking (default: 15)")
    parser.add_argument("--deep-zsteg", action="store_true", help="Run `zsteg -a` (slower, checks all LSB/MSB combinations)")
    parser.add_argument("--no-bitplanes", action="store_true", help="Skip RGBA 0-7 bit-plane image generation")
    parser.add_argument("--no-ocr", action="store_true", help="Disable tesseract OCR text extraction")
    parser.add_argument("--no-qr", action="store_true", help="Disable zbarimg QR/barcode scanning")
    parser.add_argument("--deep-ocr", action="store_true", help="Also run OCR on generated bit-planes and GIF/video frames")
    parser.add_argument("--open", action="store_true", help="Open generated index.html report in browser when finished")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show step-by-step progress while analyzing")
    parser.add_argument("--check", action="store_true", help="Check installed system tools, Python libs, and wordlists")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.check:
        print_doctor(check_environment())
        return 0

    if not args.target:
        parser.print_help()
        return 2

    target_path = os.path.abspath(args.target)
    if not os.path.isfile(target_path):
        print(f"Error: file not found: {target_path}", file=sys.stderr)
        return 1

    if args.output:
        output_dir = os.path.abspath(args.output)
    else:
        stem = os.path.splitext(os.path.basename(target_path))[0]
        safe_stem = "".join(c if c.isalnum() or c in "._-" else "_" for c in stem) or "target"
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = os.path.abspath(f"{safe_stem}_{ts}_triage")

    config = AnalysisConfig(
        target_path=target_path,
        output_dir=output_dir,
        flag_prefixes=args.flag_prefix,
        wordlist=args.wordlist,
        password=args.password,
        max_depth=max(0, args.depth),
        max_files=max(1, args.max_files),
        max_file_size_mb=max(1, args.max_size),
        crack_timeout=max(1, args.crack_timeout),
        deep_zsteg=args.deep_zsteg,
        skip_bitplanes=args.no_bitplanes,
        skip_ocr=args.no_ocr,
        skip_qr=args.no_qr,
        deep_ocr=args.deep_ocr,
        open_browser=args.open,
    )

    if args.verbose:
        print_banner(target_path, output_dir)
    engine = TriageEngine(config)
    result = engine.run(progress_cb=(lambda msg: print(msg)) if args.verbose else None)

    json_path = write_json_and_flags(result)
    html_path = write_html_report(result)
    print_summary(result, html_path=html_path, json_path=json_path)

    if config.open_browser and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY") or sys.platform == "darwin"):
        webbrowser.open(f"file://{html_path}")

    return 0
