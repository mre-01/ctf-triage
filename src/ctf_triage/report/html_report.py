"""Zero-dependency interactive dark-mode HTML dashboard with recursive tree & keyboard/zoom bit-plane viewer."""

from __future__ import annotations

import html
import json
import os
from typing import List

from ctf_triage.core.models import AnalysisResult


def _esc(s: str) -> str:
    return html.escape(s or "", quote=True)


def write_html_report(result: AnalysisResult) -> str:
    """Generate standalone index.html inside result.output_dir and return its path."""
    out_path = os.path.join(result.output_dir, "index.html")

    flags = [f for f in result.all_findings if f.kind == "flag"]

    # Collect all visual artifacts (bitplanes, spectrograms, fixed images) for the interactive modal gallery
    gallery_items: List[dict] = []
    for n in result.nodes:
        for a in n.artifacts:
            if a.kind in ("bitplane", "spectrogram", "fixed", "image") and a.rel_path.lower().endswith((".png", ".jpg", ".jpeg", ".gif", ".webp")):
                gallery_items.append(
                    {
                        "node": n.info.name,
                        "name": a.name,
                        "kind": a.kind,
                        "src": a.rel_path.replace("\\", "/"),
                    }
                )

    # Render flag cards
    if flags:
        flag_cards = "".join(
            f"""
            <div class="flag-card">
              <div class="flag-meta"><span class="badge critical">FLAG</span><span class="src">{_esc(f.source)}</span></div>
              <div class="flag-val">{_esc(f.value)}</div>
              <button class="btn-copy" onclick="copyText(this, {json.dumps(f.value)})">Copy</button>
            </div>
            """
            for f in flags
        )
    else:
        flag_cards = '<div class="empty-note">No explicit flag pattern matched automatically. Inspect findings, decoded outputs, and bit-planes below.</div>'

    # Render node sections
    node_sections = []
    for n in result.nodes:
        mismatch_badge = '<span class="badge high">EXTENSION MISMATCH</span>' if n.info.extension_mismatch else ""
        findings_html = ""
        if n.findings:
            rows = []
            for f in n.findings:
                val_html = _esc(f.value)
                if f.kind == "url":
                    val_html = f'<a href="{_esc(f.value)}" target="_blank" rel="noopener">{_esc(f.value)}</a>'
                rows.append(
                    f"""
                    <tr>
                      <td><span class="badge {_esc(f.severity)}">{_esc(f.severity.upper())}</span></td>
                      <td><strong>{_esc(f.title)}</strong><div class="muted">{_esc(f.source)}</div></td>
                      <td class="mono wrap">{val_html}</td>
                    </tr>
                    """
                )
            findings_html = f"""
            <table class="data-table">
              <thead><tr><th>Severity</th><th>Signal</th><th>Details</th></tr></thead>
              <tbody>{"".join(rows)}</tbody>
            </table>
            """
        else:
            findings_html = '<div class="empty-note">No notable findings on this file.</div>'

        # Artifacts list (non-bitplane)
        non_bp = [a for a in n.artifacts if a.kind != "bitplane"]
        art_html = ""
        if non_bp:
            items = []
            for a in non_bp:
                href = _esc(a.rel_path.replace("\\", "/"))
                preview_btn = ""
                if a.kind in ("spectrogram", "fixed", "image"):
                    preview_btn = f' <img class="thumb-inline" src="{href}" alt="{_esc(a.name)}" onclick="openViewerBySrc(\'{href}\')">'
                items.append(
                    f'<li><span class="badge info">{_esc(a.kind)}</span> '
                    f'<a href="{href}" target="_blank">{_esc(a.name)}</a> '
                    f'<span class="muted">({a.size} B, via {_esc(a.source)})</span>{preview_btn}</li>'
                )
            art_html = f'<ul class="art-list">{"".join(items)}</ul>'

        # Bit-planes strip for this node
        bps = [a for a in n.artifacts if a.kind == "bitplane"]
        bp_html = ""
        if bps:
            thumbs = "".join(
                f"""
                <div class="bp-card" onclick="openViewerBySrc('{_esc(a.rel_path.replace(chr(92), '/'))}')">
                  <img src="{_esc(a.rel_path.replace(chr(92), '/'))}" loading="lazy" alt="{_esc(a.name)}">
                  <div class="bp-label">{_esc(a.name.replace('.png', ''))}</div>
                </div>
                """
                for a in bps
            )
            bp_html = f"""
            <details open>
              <summary>Bit Planes ({len(bps)}) — click any plane for Stegsolve Keyboard & Zoom Viewer</summary>
              <div class="bp-grid">{thumbs}</div>
            </details>
            """

        node_sections.append(
            f"""
            <section class="node-card" style="margin-left: {min(n.depth, 4) * 20}px;">
              <div class="node-head">
                <div>
                  <span class="node-id">{_esc(n.node_id)}</span>
                  <span class="node-name">{_esc(n.info.name)}</span>
                  <span class="badge cat">{_esc(n.info.category)}/{_esc(n.info.subtype)}</span>
                  {mismatch_badge}
                </div>
                <div class="muted mono">
                  size={n.info.size}B · H={n.info.entropy:.2f} · depth={n.depth} · via={_esc(n.origin_tool)} · {n.duration_sec:.2f}s
                </div>
              </div>
              <div class="file-desc mono"><strong>file:</strong> {_esc(n.info.file_desc)} &nbsp;|&nbsp; <strong>magic:</strong> {_esc(n.info.magic_hex)} &nbsp;|&nbsp; <strong>sha256:</strong> {_esc(n.info.sha256[:16])}…</div>
              {findings_html}
              {art_html}
              {bp_html}
            </section>
            """
        )

    gallery_json = json.dumps(gallery_items)

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CTF-Triage Report — {_esc(os.path.basename(result.target))}</title>
<style>
  :root {{
    --bg: #0b0f14;
    --panel: #121821;
    --panel-2: #17202b;
    --border: #243142;
    --text: #e6edf3;
    --muted: #8b9bb0;
    --accent: #38bdf8;
    --green: #22c55e;
    --yellow: #f59e0b;
    --red: #ef4444;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 24px;
    background: var(--bg); color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.5;
  }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; }}
  .wrap {{ word-break: break-word; }}
  .muted {{ color: var(--muted); font-size: 0.85em; }}
  header {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline;
    border-bottom: 1px solid var(--border); padding-bottom: 14px; margin-bottom: 22px;
  }}
  h1 {{ margin: 0; font-size: 1.45rem; letter-spacing: 0.02em; color: var(--accent); }}
  h2 {{ margin: 22px 0 10px; font-size: 1.05rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }}
  .stats {{ display: flex; gap: 16px; flex-wrap: wrap; font-size: 0.9rem; color: var(--muted); }}
  .stats strong {{ color: var(--text); }}

  .flags-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 12px; }}
  .flag-card {{
    background: linear-gradient(135deg, #10251c, #121821);
    border: 1px solid #1f5c3a; border-radius: 10px; padding: 14px;
    display: flex; flex-direction: column; gap: 8px;
  }}
  .flag-meta {{ display: flex; justify-content: space-between; align-items: center; }}
  .flag-val {{ font-family: ui-monospace, monospace; font-size: 1.02rem; color: #86efac; word-break: break-all; }}
  .btn-copy {{
    align-self: flex-start; background: #1e293b; color: var(--text);
    border: 1px solid var(--border); border-radius: 6px; padding: 4px 10px; cursor: pointer;
  }}
  .btn-copy:hover {{ border-color: var(--accent); color: var(--accent); }}

  .node-card {{
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px;
    padding: 16px; margin-bottom: 16px;
  }}
  .node-head {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; align-items: center; margin-bottom: 8px; }}
  .node-id {{ font-family: monospace; color: var(--accent); margin-right: 8px; font-weight: 700; }}
  .node-name {{ font-size: 1.08rem; font-weight: 700; margin-right: 8px; }}
  .file-desc {{ background: var(--panel-2); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; margin-bottom: 12px; color: #cbd5e1; }}

  .badge {{
    display: inline-block; padding: 2px 7px; border-radius: 5px;
    font-size: 0.72rem; font-weight: 700; letter-spacing: 0.04em;
  }}
  .badge.critical {{ background: #450a0a; color: #fca5a5; border: 1px solid #991b1b; }}
  .badge.high {{ background: #451a03; color: #fcd34d; border: 1px solid #b45309; }}
  .badge.medium {{ background: #082f49; color: #7dd3fc; border: 1px solid #0369a1; }}
  .badge.low {{ background: #1e293b; color: #94a3b8; }}
  .badge.info {{ background: #1e293b; color: #cbd5e1; }}
  .badge.cat {{ background: #172554; color: #93c5fd; border: 1px solid #1d4ed8; }}

  .data-table {{ width: 100%; border-collapse: collapse; margin-bottom: 12px; }}
  .data-table th, .data-table td {{
    text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top;
  }}
  .data-table th {{ color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }}
  .data-table a {{ color: var(--accent); }}

  .art-list {{ list-style: none; padding: 0; margin: 10px 0; display: flex; flex-direction: column; gap: 6px; }}
  .art-list a {{ color: var(--accent); text-decoration: none; }}
  .art-list a:hover {{ text-decoration: underline; }}
  .thumb-inline {{ display: block; max-width: 360px; max-height: 160px; margin-top: 6px; border: 1px solid var(--border); border-radius: 6px; cursor: pointer; }}

  details summary {{ cursor: pointer; color: var(--accent); font-weight: 600; margin: 10px 0; }}
  .bp-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 10px; }}
  .bp-card {{
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px;
    overflow: hidden; cursor: pointer; transition: border-color 0.15s;
  }}
  .bp-card:hover {{ border-color: var(--accent); }}
  .bp-card img {{ width: 100%; height: 110px; object-fit: cover; display: block; image-rendering: pixelated; }}
  .bp-label {{ padding: 5px 8px; font-family: monospace; font-size: 0.78rem; text-align: center; color: #cbd5e1; }}
  .empty-note {{ color: var(--muted); font-style: italic; padding: 6px 0; }}

  /* Stegsolve-style Fullscreen Modal Viewer */
  .modal {{
    display: none; position: fixed; inset: 0; background: rgba(5, 8, 12, 0.94);
    z-index: 999; flex-direction: column;
  }}
  .modal.open {{ display: flex; }}
  .modal-bar {{
    display: flex; justify-content: space-between; align-items: center;
    padding: 10px 18px; background: var(--panel); border-bottom: 1px solid var(--border);
  }}
  .modal-controls {{ display: flex; gap: 8px; align-items: center; }}
  .modal-controls button {{
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 6px; padding: 5px 10px; cursor: pointer;
  }}
  .modal-controls button:hover {{ border-color: var(--accent); }}
  .modal-stage {{
    flex: 1; overflow: hidden; position: relative; display: flex;
    align-items: center; justify-content: center; cursor: grab;
  }}
  .modal-stage:active {{ cursor: grabbing; }}
  .modal-stage img {{ max-width: 90vw; max-height: 82vh; transform-origin: center center; user-select: none; }}
  .pixelated {{ image-rendering: pixelated; }}
</style>
</head>
<body>
  <header>
    <div>
      <h1>CTF-TRIAGE // {_esc(os.path.basename(result.target))}</h1>
      <div class="muted mono">{_esc(result.target)}</div>
    </div>
    <div class="stats">
      <div>Files: <strong>{len(result.nodes)}</strong></div>
      <div>Flags: <strong>{len(flags)}</strong></div>
      <div>Findings: <strong>{len(result.all_findings)}</strong></div>
      <div>Duration: <strong>{result.duration_sec:.2f}s</strong></div>
    </div>
  </header>

  <h2>Potential Flags</h2>
  <div class="flags-grid">{flag_cards}</div>

  <h2>Recursive Analysis Tree</h2>
  {"".join(node_sections)}

  <div id="viewerModal" class="modal">
    <div class="modal-bar">
      <div class="mono" id="viewerTitle"></div>
      <div class="modal-controls">
        <span class="muted">Keys: ←/→ or A/D prev/next · Wheel zoom · P pixel mode · R reset · Esc close</span>
        <button onclick="stepViewer(-1)">◀ Prev</button>
        <button onclick="stepViewer(1)">Next ▶</button>
        <button onclick="togglePixel()">Pixel Mode (P)</button>
        <button onclick="resetView()">Reset (R)</button>
        <button onclick="closeViewer()">✕</button>
      </div>
    </div>
    <div id="viewerStage" class="modal-stage">
      <img id="viewerImg" src="" draggable="false">
    </div>
  </div>

<script>
  const GALLERY = {gallery_json};
  let curIdx = 0, scale = 1, tx = 0, ty = 0, dragging = false, sx = 0, sy = 0;
  const modal = document.getElementById('viewerModal');
  const img = document.getElementById('viewerImg');
  const title = document.getElementById('viewerTitle');
  const stage = document.getElementById('viewerStage');

  function copyText(btn, text) {{
    navigator.clipboard.writeText(text).then(() => {{
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => btn.textContent = prev, 1200);
    }});
  }}
  function applyTransform() {{
    img.style.transform = `translate(${{tx}}px, ${{ty}}px) scale(${{scale}})`;
  }}
  function resetView() {{ scale = 1; tx = 0; ty = 0; applyTransform(); }}
  function togglePixel() {{ img.classList.toggle('pixelated'); }}
  function showIndex(i) {{
    if (!GALLERY.length) return;
    curIdx = (i + GALLERY.length) % GALLERY.length;
    const item = GALLERY[curIdx];
    img.src = item.src;
    title.textContent = `[${{curIdx + 1}}/${{GALLERY.length}}] ${{item.node}} :: ${{item.name}} (${{item.kind}})`;
    resetView();
  }}
  function openViewerBySrc(src) {{
    const idx = GALLERY.findIndex(g => g.src === src);
    showIndex(idx >= 0 ? idx : 0);
    modal.classList.add('open');
  }}
  function closeViewer() {{ modal.classList.remove('open'); }}
  function stepViewer(d) {{ showIndex(curIdx + d); }}

  stage.addEventListener('wheel', e => {{
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.2 : 0.84;
    scale = Math.min(15, Math.max(0.4, scale * factor));
    applyTransform();
  }}, {{ passive: false }});
  stage.addEventListener('dblclick', () => {{ scale = scale > 1.5 ? 1 : 3; applyTransform(); }});
  stage.addEventListener('mousedown', e => {{ dragging = true; sx = e.clientX - tx; sy = e.clientY - ty; }});
  window.addEventListener('mouseup', () => dragging = false);
  window.addEventListener('mousemove', e => {{
    if (!dragging) return;
    tx = e.clientX - sx; ty = e.clientY - sy; applyTransform();
  }});
  window.addEventListener('keydown', e => {{
    if (!modal.classList.contains('open')) return;
    if (e.key === 'Escape') closeViewer();
    else if (e.key === 'ArrowRight' || e.key === 'd' || e.key === 'D') stepViewer(1);
    else if (e.key === 'ArrowLeft' || e.key === 'a' || e.key === 'A') stepViewer(-1);
    else if (e.key === 'p' || e.key === 'P') togglePixel();
    else if (e.key === 'r' || e.key === 'R') resetView();
  }});
</script>
</body>
</html>
"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    return out_path
