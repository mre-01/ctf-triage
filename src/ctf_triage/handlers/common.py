"""Common handlers executed on (almost) every file: exiftool, strings (ASCII+UTF16), binwalk."""

from __future__ import annotations

import os
import re

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import run_cmd


def run_exiftool(ctx: NodeContext) -> None:
    """Run exiftool with -a -u -g1 to surface duplicate and unknown metadata tags."""
    res = run_cmd(["exiftool", "-a", "-u", "-g1", ctx.node.info.path], timeout=ctx.config.tool_timeout)
    if res.missing_tool:
        ctx.add_note("exiftool not installed; skipping metadata extraction.")
        return

    output = res.stdout.strip()
    if not output:
        return

    ctx.set_tool_output("exiftool", output)
    ctx.write_text_artifact("exif_report.txt", output, source="exiftool")
    ctx.scan_and_record(output, source="exiftool")


def run_strings(ctx: NodeContext) -> None:
    """Extract ASCII, UTF-16LE, and UTF-16BE strings while isolating noisy XMP/XML blocks."""
    path = ctx.node.info.path
    ascii_res = run_cmd(["strings", "-n", "5", path], timeout=ctx.config.tool_timeout)
    if ascii_res.missing_tool:
        # Pure-Python fallback
        with open(path, "rb") as f:
            raw = f.read(10 * 1024 * 1024)
        ascii_lines = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{5,}", raw)]
    else:
        ascii_lines = ascii_res.stdout.splitlines()

    # Also grab UTF-16LE & UTF-16BE (common in PE/Office/CTF challenges)
    utf16_lines: list[str] = []
    if not ascii_res.missing_tool:
        for enc in ("l", "b"):
            r = run_cmd(["strings", f"-e{enc}", "-n", "6", path], timeout=20)
            if r.returncode == 0 and r.stdout:
                utf16_lines.extend(r.stdout.splitlines())

    # Separate large Adobe XMP/XML blocks so they don't pollute regex scans
    xml_blocks: list[str] = []
    clean_lines: list[str] = []
    in_xml = False
    current_xml: list[str] = []

    for line in ascii_lines:
        s = line.strip()
        if not s:
            continue
        if not in_xml and (s.startswith("<?xpacket") or s.startswith("<?xml") or "<x:xmpmeta" in s):
            in_xml = True
            current_xml.append(s)
            continue
        if in_xml:
            current_xml.append(s)
            if "<?xpacket end=" in s or "</x:xmpmeta>" in s or "</rdf:RDF>" in s:
                in_xml = False
                xml_blocks.append("\n".join(current_xml))
                current_xml = []
            continue
        clean_lines.append(s)

    if current_xml:
        xml_blocks.append("\n".join(current_xml))

    if xml_blocks:
        xml_text = "\n\n".join(f"<!-- XML Block {i + 1} -->\n{blk}" for i, blk in enumerate(xml_blocks))
        ctx.write_text_artifact("extracted_metadata.xml", xml_text, source="strings")
        # Still check XML for explicit flags only
        ctx.scan_and_record(xml_text, source="strings_xml", include_secondary=False)

    combined_ascii = "\n".join(clean_lines)
    report_body = combined_ascii
    if utf16_lines:
        report_body += "\n\n=== UTF-16 STRINGS ===\n" + "\n".join(utf16_lines[:2000])

    if report_body.strip():
        ctx.set_tool_output("strings", report_body[:200000])
        ctx.write_text_artifact("strings_report.txt", report_body, source="strings")
        ctx.scan_and_record(combined_ascii[:300000], source="strings")
        if utf16_lines:
            ctx.scan_and_record("\n".join(utf16_lines[:2000]), source="strings_utf16")


def run_binwalk(ctx: NodeContext) -> None:
    """Scan for embedded files with binwalk and extract non-trivial payloads for recursion."""
    path = ctx.node.info.path
    res = run_cmd(["binwalk", path], timeout=ctx.config.tool_timeout)
    if res.missing_tool:
        ctx.add_note("binwalk not installed; skipping signature carving.")
        return

    output = res.stdout.strip()
    if not output:
        return

    ctx.set_tool_output("binwalk", output)
    ctx.write_text_artifact("binwalk_report.txt", output, source="binwalk")

    # Count actual signature lines (lines starting with decimal offset)
    sig_lines = [ln for ln in output.splitlines() if re.match(r"^\d+\s+0x[0-9A-Fa-f]+", ln.strip())]
    if len(sig_lines) <= 1:
        return

    # Ignore benign-only PNG zlib/TIFF noise unless there's an interesting embedded archive/file
    interesting_keywords = ("zip", "rar", "7-zip", "gzip", "bzip2", "xz", "tar", "elf", "pdf", "png", "jpeg", "gif", "wav", "sqlite", "pcap", "openssl", "executable")
    non_zero_sigs = [ln for ln in sig_lines if not ln.strip().startswith("0 ")]
    has_interesting = any(any(k in ln.lower() for k in interesting_keywords) for ln in non_zero_sigs)

    if non_zero_sigs:
        ctx.add_finding(
            Finding(
                kind="anomaly",
                title=f"Binwalk: {len(non_zero_sigs)} Embedded Signature(s) Detected",
                value="\n".join(non_zero_sigs[:8]),
                source="binwalk",
                severity="high" if has_interesting else "medium",
            )
        )

    if not has_interesting:
        return

    extract_dir = os.path.join(ctx.node.work_dir, "binwalk_extracted")
    os.makedirs(extract_dir, exist_ok=True)
    # Use -e (not recursive -M, because our engine handles recursion safely with dedup & limits)
    run_cmd(["binwalk", "-e", "--directory", extract_dir, path], timeout=ctx.config.tool_timeout)

    extracted_count = 0
    for root, _, files in os.walk(extract_dir):
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            if not os.path.isfile(fpath) or os.path.islink(fpath):
                continue
            size = os.path.getsize(fpath)
            if size == 0:
                continue
            # Skip raw zlib dumps that are just normal PNG image data unless small/interesting
            if fname.endswith(".zlib") and ctx.node.info.subtype == "png":
                continue
            extracted_count += 1
            if extracted_count > 12:
                break
            ctx.register_artifact(
                fpath,
                kind="extracted",
                source="binwalk",
                queue_for_recursion=True,
            )
