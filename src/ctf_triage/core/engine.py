"""Recursive, deduplicated, parallel CTF triage orchestration engine."""

from __future__ import annotations

import os
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple

from ctf_triage.core.detector import detect_file
from ctf_triage.core.flags import FlagScanner
from ctf_triage.core.models import (
    AnalysisConfig,
    AnalysisResult,
    Artifact,
    FileNode,
    Finding,
)


class NodeContext:
    """Thread-safe helper passed to every handler operating on a FileNode."""

    def __init__(
        self,
        node: FileNode,
        config: AnalysisConfig,
        scanner: FlagScanner,
        run_output_dir: str,
    ) -> None:
        self.node = node
        self.config = config
        self.scanner = scanner
        self.run_output_dir = run_output_dir
        self._lock = threading.Lock()
        self._queued_children: List[Tuple[str, str]] = []  # (path, origin_tool)

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            # Deduplicate identical findings on the same node
            for existing in self.node.findings:
                if existing.kind == finding.kind and existing.value == finding.value:
                    return
            self.node.findings.append(finding)

    def add_findings(self, findings: List[Finding]) -> None:
        for f in findings:
            self.add_finding(f)

    def add_note(self, note: str) -> None:
        with self._lock:
            self.node.notes.append(note)

    def set_tool_output(self, tool_name: str, text: str) -> None:
        with self._lock:
            self.node.tool_outputs[tool_name] = text

    def register_artifact(
        self,
        path: str,
        kind: str,
        source: str,
        preview: Optional[str] = None,
        queue_for_recursion: bool = False,
    ) -> Optional[Artifact]:
        if not os.path.isfile(path):
            return None
        abs_path = os.path.abspath(path)
        size = os.path.getsize(abs_path)
        rel_path = os.path.relpath(abs_path, self.run_output_dir)
        art = Artifact(
            name=os.path.basename(abs_path),
            path=abs_path,
            rel_path=rel_path,
            kind=kind,
            source=source,
            size=size,
            preview=preview,
            queue_for_recursion=queue_for_recursion,
        )
        with self._lock:
            self.node.artifacts.append(art)
            if queue_for_recursion and size > 0:
                self._queued_children.append((abs_path, source))
        return art

    def write_text_artifact(
        self,
        filename: str,
        content: str,
        source: str,
        kind: str = "report",
    ) -> Optional[Artifact]:
        out_path = os.path.join(self.node.work_dir, filename)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8", errors="replace") as f:
            f.write(content)
        preview = content[:600] if content else None
        return self.register_artifact(out_path, kind=kind, source=source, preview=preview, queue_for_recursion=False)

    def scan_and_record(self, text: str, source: str, include_secondary: bool = True) -> List[Finding]:
        self.scanner.harvest_passwords_from_text(text)
        found = self.scanner.scan_text(text, source=source, include_secondary=include_secondary)
        self.add_findings(found)
        return found

    def drain_queued_children(self) -> List[Tuple[str, str]]:
        with self._lock:
            items = list(self._queued_children)
            self._queued_children.clear()
            return items


HandlerFn = Callable[[NodeContext], None]


class TriageEngine:
    """Runs `file`-driven recursive analysis across a tree of extracted artifacts."""

    def __init__(self, config: AnalysisConfig) -> None:
        self.config = config
        self.scanner = FlagScanner(custom_prefixes=config.flag_prefixes)
        self.seen_hashes: Set[str] = set()
        self.nodes: List[FileNode] = []
        self.skipped: List[Dict[str, str]] = []

    def _get_handlers_for_node(self, node: FileNode) -> Tuple[List[Tuple[str, HandlerFn]], List[Tuple[str, HandlerFn]]]:
        """Return (parallel_handlers, sequential_followup_handlers) based on detected file type."""
        from ctf_triage.handlers import (
            archive,
            binary,
            common,
            decoder,
            document,
            image,
            network,
            unknown,
            video,
            audio,
        )

        cat = node.info.category
        sub = node.info.subtype

        parallel: List[Tuple[str, HandlerFn]] = [
            ("exiftool", common.run_exiftool),
            ("strings", common.run_strings),
        ]

        # Run binwalk on non-plain-text files (or large text)
        if cat != "text" or node.info.size > 4096:
            parallel.append(("binwalk", common.run_binwalk))

        followup: List[Tuple[str, HandlerFn]] = []

        if cat == "image":
            parallel.append(("image_integrity", image.run_image_integrity))
            if sub in ("png", "bmp"):
                parallel.append(("zsteg", image.run_zsteg))
            if sub in ("jpeg", "bmp"):
                followup.append(("steghide", image.run_steghide))
            if sub == "gif":
                parallel.append(("gif_analysis", image.run_gif_analysis))
            followup.append(("bit_planes_and_qr", image.run_visual_analysis))

        elif cat == "audio":
            parallel.append(("audio_analysis", audio.run_audio_analysis))
            if sub in ("wav", "au"):
                followup.append(("steghide", image.run_steghide))

        elif cat == "video":
            parallel.append(("video_analysis", video.run_video_analysis))

        elif cat == "archive":
            followup.append(("archive_extract", archive.run_archive_analysis))

        elif cat == "document":
            if sub == "pdf":
                parallel.append(("pdf_analysis", document.run_pdf_analysis))
            elif sub in ("docx", "xlsx", "pptx"):
                parallel.append(("office_analysis", document.run_office_analysis))

        elif cat == "network":
            parallel.append(("pcap_analysis", network.run_pcap_analysis))

        elif cat == "binary":
            parallel.append(("binary_triage", binary.run_binary_analysis))

        elif cat == "unknown" or node.info.extension_mismatch:
            parallel.append(("unknown_recovery", unknown.run_unknown_recovery))

        # Always run multi-layer decode wizard at the end of a node
        followup.append(("decode_wizard", decoder.run_decode_wizard))

        return parallel, followup

    def run(self, progress_cb: Optional[Callable[[str], None]] = None) -> AnalysisResult:
        started_dt = datetime.now()
        t0 = time.monotonic()

        os.makedirs(self.config.output_dir, exist_ok=True)
        if self.config.password:
            self.scanner.add_password_candidate(self.config.password)
        self.scanner.seed_passwords_from_filename(self.config.target_path)

        # Queue entries: (file_path, depth, parent_id, origin_tool)
        queue: Deque[Tuple[str, int, Optional[str], str]] = deque()
        queue.append((os.path.abspath(self.config.target_path), 0, None, "input"))

        node_map: Dict[str, FileNode] = {}

        while queue:
            file_path, depth, parent_id, origin_tool = queue.popleft()

            if not os.path.isfile(file_path):
                continue

            if len(self.nodes) >= self.config.max_files:
                self.skipped.append({"path": file_path, "reason": f"max_files limit ({self.config.max_files}) reached"})
                continue

            size_mb = os.path.getsize(file_path) / (1024 * 1024)
            if size_mb > self.config.max_file_size_mb:
                self.skipped.append(
                    {"path": file_path, "reason": f"size {size_mb:.1f}MB exceeds limit ({self.config.max_file_size_mb}MB)"}
                )
                continue

            info = detect_file(file_path)

            if info.sha256 in self.seen_hashes:
                self.skipped.append({"path": file_path, "reason": "duplicate SHA-256 already analyzed"})
                continue
            self.seen_hashes.add(info.sha256)

            node_idx = len(self.nodes)
            node_id = f"node_{node_idx:02d}"
            safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in info.name)[:40]
            work_dir = os.path.join(self.config.output_dir, "nodes", f"{node_id}_{safe_name}")
            os.makedirs(work_dir, exist_ok=True)

            node = FileNode(
                node_id=node_id,
                depth=depth,
                parent_id=parent_id,
                origin_tool=origin_tool,
                info=info,
                work_dir=work_dir,
            )
            self.nodes.append(node)
            node_map[node_id] = node
            if parent_id and parent_id in node_map:
                node_map[parent_id].children_ids.append(node_id)

            if progress_cb:
                indent = "  " * depth
                progress_cb(
                    f"{indent}[{node_id}] {info.name} -> {info.category}/{info.subtype} "
                    f"(entropy={info.entropy:.2f}, size={info.size}B, via={origin_tool})"
                )

            ctx = NodeContext(node, self.config, self.scanner, self.config.output_dir)

            # Record structural anomalies detected right at `file` stage
            if info.extension_mismatch and info.mismatch_reason:
                ctx.add_finding(
                    Finding(
                        kind="anomaly",
                        title="File Type / Extension Mismatch",
                        value=info.mismatch_reason,
                        source="detector",
                        severity="high",
                    )
                )
            if info.entropy >= 7.85 and info.category not in ("archive", "image", "video", "audio"):
                ctx.add_finding(
                    Finding(
                        kind="anomaly",
                        title="Very High Entropy (Possible Encryption/Compression)",
                        value=f"Shannon entropy = {info.entropy:.3f} bits/byte",
                        source="detector",
                        severity="medium",
                    )
                )

            node_t0 = time.monotonic()
            parallel_handlers, followup_handlers = self._get_handlers_for_node(node)

            # Run independent handlers concurrently
            if parallel_handlers:
                with ThreadPoolExecutor(max_workers=max(1, self.config.workers)) as pool:
                    future_map = {pool.submit(fn, ctx): name for name, fn in parallel_handlers}
                    for fut in as_completed(future_map):
                        h_name = future_map[fut]
                        node.handlers_run.append(h_name)
                        try:
                            fut.result()
                        except Exception as exc:
                            ctx.add_note(f"[{h_name}] error: {exc}")

            # Run follow-up handlers sequentially (they benefit from harvested passwords/strings/fixed files)
            for h_name, fn in followup_handlers:
                node.handlers_run.append(h_name)
                try:
                    fn(ctx)
                except Exception as exc:
                    ctx.add_note(f"[{h_name}] error: {exc}")

            node.duration_sec = time.monotonic() - node_t0

            # Enqueue any extracted/recovered child artifacts if within depth limit
            children = ctx.drain_queued_children()
            for child_path, child_origin in children:
                if depth + 1 <= self.config.max_depth:
                    self.scanner.seed_passwords_from_filename(child_path)
                    queue.append((child_path, depth + 1, node_id, child_origin))
                else:
                    self.skipped.append(
                        {"path": child_path, "reason": f"max_depth ({self.config.max_depth}) reached"}
                    )

        # Aggregate deduplicated findings across all nodes
        all_findings: List[Finding] = []
        seen_global: Set[Tuple[str, str]] = set()
        for n in self.nodes:
            for f in n.findings:
                key = (f.kind, f.value)
                if key not in seen_global:
                    seen_global.add(key)
                    all_findings.append(f)

        # Sort findings: critical (flag) first, then high, medium, low, info
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda x: sev_order.get(x.severity, 5))

        finished_dt = datetime.now()
        return AnalysisResult(
            target=os.path.abspath(self.config.target_path),
            output_dir=os.path.abspath(self.config.output_dir),
            started_at=started_dt.isoformat(timespec="seconds"),
            finished_at=finished_dt.isoformat(timespec="seconds"),
            duration_sec=time.monotonic() - t0,
            nodes=self.nodes,
            all_findings=all_findings,
            skipped_files=self.skipped,
        )
