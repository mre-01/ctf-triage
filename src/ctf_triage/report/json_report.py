"""Machine-readable report.json and quick-glance FOUND_FLAGS.txt writers."""

from __future__ import annotations

import json
import os

from ctf_triage.core.models import AnalysisResult


def write_json_and_flags(result: AnalysisResult) -> str:
    """Write report.json and FOUND_FLAGS.txt into result.output_dir; return report.json path."""
    json_path = os.path.join(result.output_dir, "report.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(result.to_dict(), f, indent=2, ensure_ascii=False)

    flags_path = os.path.join(result.output_dir, "FOUND_FLAGS.txt")
    lines = [
        "=== CTF-TRIAGE FINDINGS SUMMARY ===",
        f"Target   : {result.target}",
        f"Analyzed : {len(result.nodes)} file(s) in {result.duration_sec:.2f}s",
        "",
    ]

    flags = [x for x in result.all_findings if x.kind == "flag"]
    lines.append(f"--- FLAGS ({len(flags)}) ---")
    if flags:
        for fl in flags:
            lines.append(f"{fl.value}   [{fl.source}]")
    else:
        lines.append("(none matched)")

    lines.append("")
    lines.append("--- HIGH / MEDIUM FINDINGS ---")
    for item in result.all_findings:
        if item.kind == "flag":
            continue
        if item.severity in ("critical", "high", "medium"):
            lines.append(f"[{item.severity.upper()}] {item.title} ({item.source}): {item.value}")

    with open(flags_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return json_path
