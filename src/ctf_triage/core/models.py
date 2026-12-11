"""Data models for CTF Triage analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class AnalysisConfig:
    """Runtime configuration for a triage run."""

    target_path: str
    output_dir: str
    flag_prefixes: List[str] = field(default_factory=list)
    wordlist: Optional[str] = None
    password: Optional[str] = None
    max_depth: int = 4
    max_files: int = 40
    max_file_size_mb: int = 100
    crack_timeout: int = 15
    tool_timeout: int = 45
    deep_zsteg: bool = False
    skip_bitplanes: bool = False
    skip_ocr: bool = False
    skip_qr: bool = False
    deep_ocr: bool = False
    open_browser: bool = False
    workers: int = 4


@dataclass
class Finding:
    """A single security/CTF signal discovered during analysis."""

    kind: str  # flag, secret, url, email, ip, anomaly, decoded, info, credential, hint
    title: str
    value: str
    source: str
    severity: str = "info"  # critical (flag), high, medium, low, info
    details: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "title": self.title,
            "value": self.value,
            "source": self.source,
            "severity": self.severity,
            "details": self.details,
        }


@dataclass
class Artifact:
    """A generated or extracted file associated with a FileNode."""

    name: str
    path: str  # absolute path on disk
    rel_path: str  # path relative to run output_dir
    kind: str  # report, extracted, image, bitplane, spectrogram, fixed, decoded, raw
    source: str
    size: int = 0
    preview: Optional[str] = None
    queue_for_recursion: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "rel_path": self.rel_path,
            "kind": self.kind,
            "source": self.source,
            "size": self.size,
            "preview": self.preview,
        }


@dataclass
class FileInfo:
    """Detection metadata produced by `file` + magic bytes + entropy."""

    path: str
    name: str
    size: int
    sha256: str
    file_desc: str
    mime_type: str
    magic_hex: str
    category: str  # image, audio, video, archive, document, network, binary, text, unknown
    subtype: str  # png, jpeg, gif, wav, zip, pdf, elf, pe, pcap, etc.
    entropy: float
    extension: str
    extension_mismatch: bool = False
    mismatch_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "size": self.size,
            "sha256": self.sha256,
            "file_desc": self.file_desc,
            "mime_type": self.mime_type,
            "magic_hex": self.magic_hex,
            "category": self.category,
            "subtype": self.subtype,
            "entropy": round(self.entropy, 4),
            "extension": self.extension,
            "extension_mismatch": self.extension_mismatch,
            "mismatch_reason": self.mismatch_reason,
        }


@dataclass
class FileNode:
    """One analyzed file in the recursive triage tree."""

    node_id: str
    depth: int
    parent_id: Optional[str]
    origin_tool: str
    info: FileInfo
    work_dir: str
    handlers_run: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    artifacts: List[Artifact] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    tool_outputs: Dict[str, str] = field(default_factory=dict)
    children_ids: List[str] = field(default_factory=list)
    duration_sec: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "depth": self.depth,
            "parent_id": self.parent_id,
            "origin_tool": self.origin_tool,
            "info": self.info.to_dict(),
            "handlers_run": self.handlers_run,
            "findings": [f.to_dict() for f in self.findings],
            "artifacts": [a.to_dict() for a in self.artifacts],
            "notes": self.notes,
            "children_ids": self.children_ids,
            "duration_sec": round(self.duration_sec, 3),
        }


@dataclass
class AnalysisResult:
    """Complete output of a triage run."""

    target: str
    output_dir: str
    started_at: str
    finished_at: str
    duration_sec: float
    nodes: List[FileNode]
    all_findings: List[Finding]
    skipped_files: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "output_dir": self.output_dir,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_sec": round(self.duration_sec, 3),
            "node_count": len(self.nodes),
            "finding_count": len(self.all_findings),
            "flags": [f.to_dict() for f in self.all_findings if f.kind == "flag"],
            "nodes": [n.to_dict() for n in self.nodes],
            "skipped_files": self.skipped_files,
        }
