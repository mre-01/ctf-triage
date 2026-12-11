"""Document forensics handler: PDF (pdfinfo, pdftotext, pdfimages, JS/URI) & Office OOXML (docx/xlsx/pptx)."""

from __future__ import annotations

import os
import re
import zipfile

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import find_tool, run_cmd


def run_pdf_analysis(ctx: NodeContext) -> None:
    path = ctx.node.info.path

    # 1. pdfinfo
    info = run_cmd(["pdfinfo", path], timeout=20)
    if not info.missing_tool and info.stdout.strip():
        ctx.write_text_artifact("pdfinfo.txt", info.stdout, source="pdfinfo")
        ctx.scan_and_record(info.stdout, source="pdfinfo")
        if "Encrypted:      yes" in info.stdout or "Encrypted: yes" in info.stdout:
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title="Encrypted PDF Document",
                    value="PDF has encryption enabled; try pdf2john + john.",
                    source="pdfinfo",
                    severity="high",
                )
            )

    # 2. pdftotext
    txt = run_cmd(["pdftotext", path, "-"], timeout=20)
    if not txt.missing_tool and txt.stdout.strip():
        ctx.write_text_artifact("pdf_text.txt", txt.stdout, source="pdftotext")
        ctx.scan_and_record(txt.stdout, source="pdftotext")

    # 3. Extract embedded images via pdfimages
    if find_tool("pdfimages"):
        img_dir = os.path.join(ctx.node.work_dir, "pdf_images")
        os.makedirs(img_dir, exist_ok=True)
        run_cmd(["pdfimages", "-png", path, os.path.join(img_dir, "img")], timeout=30)
        for fname in sorted(os.listdir(img_dir))[:8]:
            fpath = os.path.join(img_dir, fname)
            if os.path.isfile(fpath) and os.path.getsize(fpath) > 0:
                ctx.register_artifact(fpath, kind="extracted", source="pdfimages", queue_for_recursion=True)

    # 4. Raw PDF keyword check (JavaScript, OpenAction, EmbeddedFile, Launch)
    try:
        with open(path, "rb") as f:
            raw = f.read(5 * 1024 * 1024)
        suspicious_tags = [b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/EmbeddedFile", b"/Launch", b"/URI"]
        found_tags = [t.decode() for t in suspicious_tags if t in raw]
        if found_tags:
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title="Suspicious PDF Objects Detected",
                    value=", ".join(found_tags),
                    source="pdf_raw",
                    severity="medium",
                )
            )
    except OSError:
        pass


def run_office_analysis(ctx: NodeContext) -> None:
    """Inspect OOXML (DOCX/XLSX/PPTX) internals: XML text, comments, core properties, embedded media & macros."""
    path = ctx.node.info.path
    extract_dir = os.path.join(ctx.node.work_dir, "office_extracted")
    os.makedirs(extract_dir, exist_ok=True)

    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            ctx.write_text_artifact("office_structure.txt", "\n".join(names), source="office")

            # Flag VBA macros immediately
            macros = [n for n in names if "vbaproject" in n.lower() or n.lower().endswith(".bin")]
            if macros:
                ctx.add_finding(
                    Finding(
                        kind="anomaly",
                        title="Office VBA Macro / Binary Payload Present",
                        value=", ".join(macros),
                        source="office",
                        severity="high",
                    )
                )

            # Extract and scan XML text & metadata
            xml_texts = []
            for name in names:
                low = name.lower()
                if low.endswith(".xml") or low.endswith(".rels"):
                    try:
                        raw = zf.read(name).decode("utf-8", errors="replace")
                        # Strip XML tags to get readable text
                        plain = re.sub(r"<[^>]+>", " ", raw)
                        plain = re.sub(r"\s+", " ", plain).strip()
                        if plain:
                            xml_texts.append(f"=== {name} ===\n{plain}")
                            ctx.scan_and_record(plain, source=f"office:{name}")
                    except Exception:
                        continue
                elif any(low.startswith(p) for p in ("word/media/", "xl/media/", "ppt/media/", "word/embeddings/", "xl/embeddings/")) or "vbaproject" in low:
                    out_path = os.path.join(extract_dir, os.path.basename(name))
                    with open(out_path, "wb") as out:
                        out.write(zf.read(name))
                    ctx.register_artifact(out_path, kind="extracted", source="office_embedded", queue_for_recursion=True)

            if xml_texts:
                ctx.write_text_artifact("office_text.txt", "\n\n".join(xml_texts), source="office")
    except Exception as exc:
        ctx.add_note(f"Office OOXML analysis error: {exc}")
