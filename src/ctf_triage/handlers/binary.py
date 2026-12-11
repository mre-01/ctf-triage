"""Binary triage handler (ELF / PE): architecture, mitigations (NX/PIE/Canary/RELRO), sections, packers, imports."""

from __future__ import annotations

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import run_cmd


def _triage_elf(ctx: NodeContext) -> None:
    path = ctx.node.info.path
    hdr = run_cmd(["readelf", "-h", path], timeout=15)
    if hdr.missing_tool:
        ctx.add_note("readelf not installed; skipping detailed ELF triage.")
        return

    prog = run_cmd(["readelf", "-lW", path], timeout=15)
    dyn = run_cmd(["readelf", "-dW", path], timeout=15)
    syms = run_cmd(["readelf", "-sW", path], timeout=15)
    secs = run_cmd(["readelf", "-SW", path], timeout=15)

    # Compute checksec-style mitigations directly from readelf output
    mitigations = []
    # PIE
    if "DYN (" in hdr.stdout:
        mitigations.append("PIE: Enabled")
    elif "EXEC (" in hdr.stdout:
        mitigations.append("PIE: Disabled (No PIE)")

    # NX
    if "GNU_STACK" in prog.stdout:
        nx_line = next((ln for ln in prog.stdout.splitlines() if "GNU_STACK" in ln), "")
        if "RWE" in nx_line:
            mitigations.append("NX: Disabled (Executable Stack!)")
        else:
            mitigations.append("NX: Enabled")

    # RELRO
    if "GNU_RELRO" in prog.stdout:
        if "BIND_NOW" in dyn.stdout:
            mitigations.append("RELRO: Full")
        else:
            mitigations.append("RELRO: Partial")
    else:
        mitigations.append("RELRO: None")

    # Stack Canary
    if "__stack_chk_fail" in syms.stdout:
        mitigations.append("Canary: Enabled")
    else:
        mitigations.append("Canary: Disabled")

    # Stripped?
    if ".symtab" not in secs.stdout:
        mitigations.append("Symbols: Stripped")
    else:
        mitigations.append("Symbols: Not Stripped")

    summary = " | ".join(mitigations)
    ctx.add_finding(
        Finding(
            kind="info",
            title="ELF Security Mitigations (Checksec)",
            value=summary,
            source="elf_triage",
            severity="medium",
        )
    )

    # Interesting dangerous/CTF functions
    interesting_funcs = [
        "gets", "strcpy", "sprintf", "system", "execve", "popen",
        "mprotect", "ptrace", "strcmp", "strncmp", "memcmp", "win", "flag", "shell", "backdoor",
    ]
    found_funcs = []
    for fn in interesting_funcs:
        if f" {fn}" in syms.stdout or f" {fn}@" in syms.stdout:
            found_funcs.append(fn)
    if found_funcs:
        ctx.add_finding(
            Finding(
                kind="hint",
                title="Interesting ELF Symbols / Imports",
                value=", ".join(found_funcs),
                source="elf_triage",
                severity="medium",
            )
        )

    full_report = (
        f"=== CHECKSEC ===\n{summary}\n\n"
        f"=== ELF HEADER ===\n{hdr.stdout}\n\n"
        f"=== SECTIONS ===\n{secs.stdout}\n\n"
        f"=== SYMBOLS (truncated) ===\n{syms.stdout[:30000]}"
    )
    ctx.write_text_artifact("elf_triage.txt", full_report, source="elf_triage")


def _check_packers(ctx: NodeContext) -> None:
    try:
        with open(ctx.node.info.path, "rb") as f:
            raw = f.read(2 * 1024 * 1024)
    except OSError:
        return

    packers = []
    if b"UPX!" in raw or b"UPX0" in raw or b"UPX1" in raw:
        packers.append("UPX (try `upx -d <file>`)")
    if b"PyInstaller" in raw or b"MEI\x0c\x0b\x0a\x0b\x0e" in raw:
        packers.append("PyInstaller")
    if b".NET" in raw and b"mscoree.dll" in raw:
        packers.append(".NET Assembly (try dnSpy / ILSpy)")

    if packers:
        ctx.add_finding(
            Finding(
                kind="anomaly",
                title="Packer / Runtime Detected",
                value=", ".join(packers),
                source="binary_packer",
                severity="high",
            )
        )


def run_binary_analysis(ctx: NodeContext) -> None:
    _check_packers(ctx)
    if ctx.node.info.subtype == "elf":
        _triage_elf(ctx)
    elif ctx.node.info.subtype == "pe":
        ctx.add_note("PE executable detected; check strings_report.txt and packer findings.")
