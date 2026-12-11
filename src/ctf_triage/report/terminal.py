"""Clean, minimalist ANSI terminal output for triage summaries and environment doctor."""

from __future__ import annotations

import os
import sys
from typing import Dict, List

from ctf_triage.core.models import AnalysisResult

USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

RESET = "\033[0m" if USE_COLOR else ""
BOLD = "\033[1m" if USE_COLOR else ""
DIM = "\033[2m" if USE_COLOR else ""
RED = "\033[91m" if USE_COLOR else ""
GREEN = "\033[92m" if USE_COLOR else ""
YELLOW = "\033[93m" if USE_COLOR else ""
BLUE = "\033[94m" if USE_COLOR else ""
CYAN = "\033[96m" if USE_COLOR else ""


def _sev_color(sev: str) -> str:
    return {
        "critical": RED + BOLD,
        "high": YELLOW + BOLD,
        "medium": CYAN,
        "low": DIM,
        "info": BLUE,
    }.get(sev, "")


def _fmt_size(size: int) -> str:
    if size < 1024:
        return f"{size}B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f}KB"
    return f"{size / (1024 * 1024):.1f}MB"


def _short_path(path: str) -> str:
    try:
        rel = os.path.relpath(path, os.getcwd())
        if not rel.startswith(".."):
            return f"./{rel}"
    except ValueError:
        pass
    return path


def print_banner(target: str, output_dir: str) -> None:
    """Only used in verbose mode."""
    print(f"{DIM}ctf-triage: {os.path.basename(target)} -> {_short_path(output_dir)}{RESET}")


def print_summary(result: AnalysisResult, html_path: str, json_path: str) -> None:
    root = result.nodes[0] if result.nodes else None
    if root:
        mismatch = f" {RED}[MISMATCH]{RESET}" if root.info.extension_mismatch else ""
        print(
            f"{BOLD}{CYAN}ctf-triage{RESET}  {BOLD}{root.info.name}{RESET} "
            f"{DIM}({root.info.category}/{root.info.subtype} · {_fmt_size(root.info.size)} · "
            f"H={root.info.entropy:.2f} · {result.duration_sec:.2f}s){RESET}{mismatch}"
        )

    # Show tree only when recursive extraction discovered child files
    if len(result.nodes) > 1:
        print()
        for n in result.nodes[1:]:
            indent = "  " * n.depth
            flag_cnt = sum(1 for f in n.findings if f.kind == "flag")
            flag_tag = f" {GREEN}{BOLD}[{flag_cnt} FLAG]{RESET}" if flag_cnt else ""
            mismatch = f" {RED}[MISMATCH]{RESET}" if n.info.extension_mismatch else ""
            print(
                f"{indent}└─ {BOLD}{n.info.name}{RESET} "
                f"{DIM}({n.info.category}/{n.info.subtype} · {_fmt_size(n.info.size)} · via {n.origin_tool}){RESET}"
                f"{mismatch}{flag_tag}"
            )

    flags = [f for f in result.all_findings if f.kind == "flag"]
    flag_vals = {f.value for f in flags}
    signals = [
        f for f in result.all_findings
        if f.kind != "flag" and f.value not in flag_vals and f.severity in ("critical", "high")
    ]
    if not flags and not signals:
        signals = [
            f for f in result.all_findings
            if f.kind != "flag" and f.value not in flag_vals and f.severity == "medium"
        ]

    if flags:
        print(f"\n{GREEN}{BOLD}FLAGS{RESET}")
        for f in flags:
            print(f"  {GREEN}{BOLD}{f.value}{RESET}  {DIM}[{f.source}]{RESET}")
    else:
        print(f"\n{YELLOW}No flag matched.{RESET}")

    if signals:
        print(f"\n{BOLD}FINDINGS{RESET}")
        for f in signals[:10]:
            c = _sev_color(f.severity)
            val = f.value.replace("\n", " | ")[:120]
            print(f"  {c}{f.severity.upper():<8}{RESET} {f.title}: {val} {DIM}({f.source}){RESET}")

    print(f"\n{DIM}Report: {_short_path(html_path)}{RESET}")


def print_doctor(env: Dict[str, List[Dict[str, str]]]) -> None:
    print(f"{BOLD}{CYAN}ctf-triage --check{RESET}\n")
    for section_title, key in [("System Tools", "tools"), ("Python Libraries", "python"), ("Wordlists", "wordlist")]:
        print(f"{BOLD}{section_title}:{RESET}")
        for item in env[key]:
            ok = item["status"] == "OK"
            badge = f"{GREEN}OK     {RESET}" if ok else f"{RED}MISSING{RESET}"
            extra = item["path"] if ok and item["path"] else (f"-> {item['hint']}" if not ok else "")
            print(f"  [{badge}] {item['name']:<12} {DIM}({item['category']:<18}){RESET} {extra}")
        print()
