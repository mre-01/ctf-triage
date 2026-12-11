"""Network capture (PCAP/PCAPNG) triage handler powered by tshark."""

from __future__ import annotations

import os

from ctf_triage.core.engine import NodeContext
from ctf_triage.core.models import Finding
from ctf_triage.core.runner import find_tool, run_cmd


def run_pcap_analysis(ctx: NodeContext) -> None:
    path = ctx.node.info.path
    if not find_tool("tshark"):
        ctx.add_note("tshark not installed; skipping PCAP network triage.")
        return

    # 1. Protocol hierarchy
    phs = run_cmd(["tshark", "-r", path, "-q", "-z", "io,phs"], timeout=ctx.config.tool_timeout)
    if phs.stdout.strip():
        ctx.write_text_artifact("pcap_protocols.txt", phs.stdout, source="tshark")

    # 2. HTTP requests & Basic Auth / URIs
    http = run_cmd(
        [
            "tshark", "-r", path, "-Y", "http.request || http.response",
            "-T", "fields",
            "-e", "frame.number", "-e", "ip.src", "-e", "http.request.method",
            "-e", "http.host", "-e", "http.request.uri", "-e", "http.authorization",
        ],
        timeout=ctx.config.tool_timeout,
    )
    if http.stdout.strip():
        ctx.write_text_artifact("pcap_http.txt", http.stdout, source="tshark_http")
        ctx.scan_and_record(http.stdout, source="tshark_http")

    # 3. DNS queries (classic CTF DNS exfiltration!)
    dns = run_cmd(
        ["tshark", "-r", path, "-Y", "dns.qry.name", "-T", "fields", "-e", "dns.qry.name"],
        timeout=ctx.config.tool_timeout,
    )
    if dns.stdout.strip():
        unique_q = list(dict.fromkeys(ln.strip() for ln in dns.stdout.splitlines() if ln.strip()))
        dns_text = "\n".join(unique_q)
        ctx.write_text_artifact("pcap_dns_queries.txt", dns_text, source="tshark_dns")
        ctx.scan_and_record(dns_text, source="tshark_dns")
        # Detect suspiciously long / hex-like subdomains
        long_subs = [q for q in unique_q if len(q.split(".")[0]) >= 24]
        if long_subs:
            ctx.add_finding(
                Finding(
                    kind="anomaly",
                    title=f"Possible DNS Exfiltration ({len(long_subs)} long labels)",
                    value="\n".join(long_subs[:6]),
                    source="tshark_dns",
                    severity="high",
                )
            )

    # 4. Cleartext protocols (FTP/Telnet/SMTP/IRC) & printable TCP payloads
    creds = run_cmd(
        ["tshark", "-r", path, "-Y", "ftp || telnet || smtp || pop || imap || irc", "-T", "fields", "-e", "frame.number", "-e", "text"],
        timeout=ctx.config.tool_timeout,
    )
    if creds.stdout.strip():
        ctx.write_text_artifact("pcap_cleartext.txt", creds.stdout, source="tshark_cleartext")
        ctx.scan_and_record(creds.stdout, source="tshark_cleartext")

    # 5. Export HTTP objects (queued for recursion!)
    http_dir = os.path.join(ctx.node.work_dir, "pcap_http_objects")
    os.makedirs(http_dir, exist_ok=True)
    run_cmd(["tshark", "-r", path, "-q", "--export-objects", f"http,{http_dir}"], timeout=ctx.config.tool_timeout)
    exported = 0
    for fname in sorted(os.listdir(http_dir)):
        fpath = os.path.join(http_dir, fname)
        if os.path.isfile(fpath) and os.path.getsize(fpath) > 0:
            ctx.register_artifact(fpath, kind="extracted", source="tshark_http_obj", queue_for_recursion=True)
            exported += 1
            if exported >= 12:
                break
    if exported:
        ctx.add_finding(
            Finding(
                kind="info",
                title=f"Exported {exported} HTTP Object(s) from PCAP",
                value="Queued for recursive analysis",
                source="tshark_http_obj",
                severity="medium",
            )
        )
