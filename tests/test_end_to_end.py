"""End-to-end verification suite exercising every capability of ctf-triage via CLI."""

from __future__ import annotations

import base64
import codecs
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import wave
import zipfile
import zlib
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
CLI_SCRIPT = str(ROOT_DIR / "ctftriage.py")


def run_cli(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    cmd = [sys.executable, CLI_SCRIPT, *args]
    return subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )


def make_png_bytes(
    width: int,
    height: int,
    rows: list[bytes] | None = None,
    text_chunks: list[tuple[bytes, bytes]] | None = None,
    corrupt_height: int | None = None,
) -> bytes:
    """Build a valid PNG (optionally with tEXt chunks or corrupted IHDR height preserving CRC)."""

    def chunk(tag: bytes, data: bytes, override_crc: int | None = None) -> bytes:
        crc = override_crc if override_crc is not None else (zlib.crc32(tag + data) & 0xFFFFFFFF)
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    true_ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    true_crc = zlib.crc32(b"IHDR" + true_ihdr) & 0xFFFFFFFF

    if corrupt_height is not None:
        stored_ihdr = struct.pack(">IIBBBBB", width, corrupt_height, 8, 2, 0, 0, 0)
        ihdr_chunk = chunk(b"IHDR", stored_ihdr, override_crc=true_crc)
    else:
        ihdr_chunk = chunk(b"IHDR", true_ihdr)

    if rows is None:
        raw = b"".join(
            b"\x00" + b"".join(bytes([(x * 7) % 256, (y * 9) % 256, 120]) for x in range(width))
            for y in range(height)
        )
    else:
        raw = b"".join(b"\x00" + r for r in rows)

    parts = [b"\x89PNG\r\n\x1a\n", ihdr_chunk]
    for k, v in (text_chunks or []):
        parts.append(chunk(b"tEXt", k + b"\x00" + v))
    parts.append(chunk(b"IDAT", zlib.compress(raw)))
    parts.append(chunk(b"IEND", b""))
    return b"".join(parts)


def make_gif_with_ascii_delays(message: str) -> bytes:
    """Build a valid GIF89a whose Graphic Control Extension delays encode ASCII bytes."""
    # Logical Screen Descriptor: 2x2, Global Color Table (2 colors: black & white)
    header = b"GIF89a"
    lsd = struct.pack("<HHBBB", 2, 2, 0x80, 0, 0)
    gct = b"\x00\x00\x00\xff\xff\xff"
    frames = []
    # Minimal 2x2 LZW image block
    img_desc = struct.pack("<BHHHHB", 0x2C, 0, 0, 2, 2, 0)
    img_data = b"\x02\x02\x44\x01\x00"
    for ch in message:
        delay = ord(ch)
        gce = b"\x21\xf9\x04\x00" + struct.pack("<H", delay) + b"\x00\x00"
        frames.append(gce + img_desc + img_data)
    return header + lsd + gct + b"".join(frames) + b"\x3b"


def make_wav_with_lsb(path: str, secret: bytes) -> None:
    """Create a 16-bit mono PCM WAV whose sample LSBs store `secret`."""
    bits = []
    for byte in secret:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    # Pad with silence frames (total 8000 samples = 0.5s @ 16kHz)
    n_samples = max(8000, len(bits) + 64)
    samples = bytearray()
    for i in range(n_samples):
        val = 1000 if (i // 20) % 2 == 0 else -1000
        if i < len(bits):
            val = (val & ~1) | bits[i]
        samples.extend(struct.pack("<h", val))

    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(16000)
        wf.writeframes(bytes(samples))


def make_pcap_with_dns_and_http(path: str) -> None:
    """Create a valid libpcap file containing a long DNS exfil query and a cleartext HTTP flag."""

    def ip_checksum(hdr: bytes) -> int:
        if len(hdr) % 2 == 1:
            hdr += b"\x00"
        s = sum(struct.unpack(f"!{len(hdr)//2}H", hdr))
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return (~s) & 0xFFFF

    def wrap_eth_ipv4(proto: int, src_ip: str, dst_ip: str, payload: bytes) -> bytes:
        eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
        total_len = 20 + len(payload)
        hdr_no_chk = struct.pack(
            "!BBHHHBBH4s4s",
            0x45, 0, total_len, 0x1234, 0, 64, proto, 0,
            socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        )
        chk = ip_checksum(hdr_no_chk)
        ip_hdr = hdr_no_chk[:10] + struct.pack("!H", chk) + hdr_no_chk[12:]
        return eth + ip_hdr + payload

    # Packet 1: UDP DNS query for long exfil subdomain
    qname_labels = [b"deadbeefcafebabe1234567890abcdef", b"exfil", b"ctf"]
    qname = b"".join(bytes([len(l)]) + l for l in qname_labels) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x1337, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", 54321, 53, 8 + len(dns), 0) + dns
    pkt1 = wrap_eth_ipv4(17, "10.0.0.2", "8.8.8.8", udp)

    # Packet 2: TCP HTTP GET carrying a flag
    http_payload = b"GET /vault?token=flag{pcap_http_ok} HTTP/1.1\r\nHost: ctf.local\r\n\r\n"
    tcp = struct.pack("!HHIIBBHHH", 44444, 80, 1, 1, 0x50, 0x18, 8192, 0, 0) + http_payload
    pkt2 = wrap_eth_ipv4(6, "10.0.0.2", "10.0.0.9", tcp)

    # PCAP global header (little-endian, LINKTYPE_ETHERNET = 1)
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    with open(path, "wb") as f:
        f.write(ghdr)
        for idx, pkt in enumerate((pkt1, pkt2), start=1):
            f.write(struct.pack("<IIII", 1700000000 + idx, 0, len(pkt), len(pkt)))
            f.write(pkt)


def make_minimal_pdf(path: str, text_line: str) -> None:
    """Create a valid PDF 1.4 document with text and a /JavaScript marker."""
    stream = f"BT /F1 12 Tf 72 720 Td ({text_line}) Tj ET".encode("ascii")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert(1)) >> >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n",
        f"4 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
        b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
    ]
    buf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for o in objs:
        offsets.append(len(buf))
        buf.extend(o)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    with open(path, "wb") as f:
        f.write(buf)


def make_minimal_docx(path: str, flag_text: str) -> None:
    """Create a valid OOXML DOCX with a flag in word/document.xml and a dummy vbaProject.bin."""
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/></Types>',
        )
        zf.writestr(
            "word/document.xml",
            f'<?xml version="1.0" encoding="UTF-8"?><w:document><w:body><w:p><w:r><w:t>{flag_text}</w:t></w:r></w:p></w:body></w:document>',
        )
        zf.writestr("word/vbaProject.bin", b"DUMMY_VBA_MACRO_PAYLOAD")


class TestCTFTriageEndToEnd(unittest.TestCase):
    """Verifies every ctf-triage handler and report generator end-to-end."""

    def _load_report(self, out_dir: str) -> dict:
        report_json = os.path.join(out_dir, "report.json")
        self.assertTrue(os.path.isfile(report_json), "report.json not created")
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "index.html")), "index.html not created")
        self.assertTrue(os.path.isfile(os.path.join(out_dir, "FOUND_FLAGS.txt")), "FOUND_FLAGS.txt not created")
        with open(report_json, "r", encoding="utf-8") as f:
            return json.load(f)

    def _all_flag_values(self, report: dict) -> set[str]:
        return {f["value"] for f in report.get("flags", [])}

    def _all_finding_titles(self, report: dict) -> list[str]:
        titles = []
        for n in report.get("nodes", []):
            for f in n.get("findings", []):
                titles.append(f["title"])
        return titles

    def test_01_doctor_check(self) -> None:
        res = run_cli("--check")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("System Tools:", res.stdout)
        self.assertIn("file", res.stdout)
        self.assertIn("strings", res.stdout)

    def test_02_png_ihdr_repair_text_chunk_trailing_zip_recursive_decode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inner_zip = os.path.join(tmp, "inner.zip")
            double_enc = base64.b64encode("SiberVatan{recursive_zip_decode_ok}".encode().hex().encode()).decode()
            with zipfile.ZipFile(inner_zip, "w") as zf:
                zf.writestr("payload.txt", f"encoded:\n{double_enc}\n")

            png_bytes = make_png_bytes(
                width=32,
                height=32,
                text_chunks=[(b"Comment", b"flag{png_text_chunk_ok}")],
                corrupt_height=16,
            )
            target = os.path.join(tmp, "challenge.png")
            with open(target, "wb") as f:
                f.write(png_bytes + Path(inner_zip).read_bytes())

            out_dir = os.path.join(tmp, "out")
            res = run_cli(target, "-f", "SiberVatan", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            flags = self._all_flag_values(report)
            titles = self._all_finding_titles(report)

            self.assertIn("flag{png_text_chunk_ok}", flags)
            self.assertIn("SiberVatan{recursive_zip_decode_ok}", flags)
            self.assertTrue(any("PNG IHDR Dimensions Repaired" in t for t in titles), titles)
            self.assertTrue(any("PNG Trailing Data After IEND" in t for t in titles), titles)
            # Verify bit-planes and fixed_dimensions.png were produced
            root_arts = {a["name"] for a in report["nodes"][0]["artifacts"]}
            self.assertIn("fixed_dimensions.png", root_arts)
            self.assertIn("invert_rgb.png", root_arts)
            self.assertIn("red_bit0.png", root_arts)

    def test_03_jpeg_eoi_trailing_recursive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Generate a valid minimal JPEG using ffmpeg if available, else minimal SOI+EOI
            jpg_path = os.path.join(tmp, "base.jpg")
            png_tmp = os.path.join(tmp, "base.png")
            with open(png_tmp, "wb") as f:
                f.write(make_png_bytes(16, 16))
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", png_tmp, jpg_path], check=False)
            base_jpg = Path(jpg_path).read_bytes() if os.path.isfile(jpg_path) else b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9"

            target = os.path.join(tmp, "trailing.jpg")
            with open(target, "wb") as f:
                f.write(base_jpg + b"SECRET_AFTER_EOI flag{jpeg_eoi_trailing_ok}\n")

            out_dir = os.path.join(tmp, "out")
            res = run_cli(target, "--no-bitplanes", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertIn("flag{jpeg_eoi_trailing_ok}", self._all_flag_values(report))
            self.assertTrue(any("JPEG Trailing Data After EOI" in t for t in self._all_finding_titles(report)))

    def test_04_gif_frame_delay_stego(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "anim.gif")
            with open(target, "wb") as f:
                f.write(make_gif_with_ascii_delays("flag{gif_delay_ok}"))

            out_dir = os.path.join(tmp, "out")
            res = run_cli(target, "--no-bitplanes", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertEqual(report["nodes"][0]["info"]["subtype"], "gif")
            self.assertIn("flag{gif_delay_ok}", self._all_flag_values(report))

    def test_05_visual_1d_morse_on_image_border(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Encode "CTF MORSE OK" in row 0: white (255) = signal, black (0) = gap
            morse = "-.-. - ..-. / -- --- .-. ... . / --- -.-"
            bits: list[int] = [0, 0]
            for ch in morse:
                if ch == ".":
                    bits.extend([1, 0])
                elif ch == "-":
                    bits.extend([1, 1, 1, 0])
                elif ch == " ":
                    bits.extend([0, 0])
                elif ch == "/":
                    bits.extend([0, 0, 0, 0])
            bits.extend([0, 0, 0, 0])

            w = len(bits)
            row0 = b"".join(b"\xff\xff\xff" if b else b"\x00\x00\x00" for b in bits)
            blank = b"\x00\x00\x00" * w
            rows = [row0] + [blank] * 15

            target = os.path.join(tmp, "morse_border.png")
            with open(target, "wb") as f:
                f.write(make_png_bytes(w, 16, rows=rows))

            out_dir = os.path.join(tmp, "out")
            res = run_cli(target, "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            morse_findings = [
                f["value"]
                for n in report["nodes"]
                for f in n["findings"]
                if f["source"] == "visual_morse"
            ]
            self.assertTrue(any("CTF MORSE OK" in v for v in morse_findings), morse_findings)

    def test_06_audio_wav_lsb_and_spectrogram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "secret_audio.wav")
            make_wav_with_lsb(target, b"Hidden message: flag{wav_lsb_hidden_ok} end\x00")

            out_dir = os.path.join(tmp, "out")
            res = run_cli(target, "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertEqual(report["nodes"][0]["info"]["category"], "audio")
            self.assertIn("flag{wav_lsb_hidden_ok}", self._all_flag_values(report))
            art_names = {a["name"] for a in report["nodes"][0]["artifacts"]}
            self.assertIn("spectrogram.png", art_names)
            self.assertIn("wav_info.txt", art_names)

    def test_07_video_audio_extraction_and_metadata(self) -> None:
        if not shutil.which("ffmpeg"):
            self.skipTest("ffmpeg not installed")
        with tempfile.TemporaryDirectory() as tmp:
            wav_path = os.path.join(tmp, "tone.wav")
            make_wav_with_lsb(wav_path, b"audio track")
            mp4_path = os.path.join(tmp, "clip.mp4")
            subprocess.run(
                [
                    "ffmpeg", "-y", "-v", "error",
                    "-f", "lavfi", "-i", "color=c=blue:s=64x64:d=1",
                    "-i", wav_path,
                    "-metadata", "comment=flag{video_meta_ok}",
                    "-shortest", "-c:v", "mpeg4", "-c:a", "aac", mp4_path,
                ],
                check=True,
            )

            out_dir = os.path.join(tmp, "out")
            res = run_cli(mp4_path, "--no-bitplanes", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertEqual(report["nodes"][0]["info"]["category"], "video")
            self.assertIn("flag{video_meta_ok}", self._all_flag_values(report))
            # Extracted audio track should have been queued & analyzed recursively as audio/wav
            node_cats = [(n["info"]["name"], n["info"]["category"]) for n in report["nodes"]]
            self.assertTrue(any(cat == "audio" for _, cat in node_cats), node_cats)

    def test_08_archive_nested_zip_comment_and_targz(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            targz_path = os.path.join(tmp, "nested.tar.gz")
            with tarfile.open(targz_path, "w:gz") as tf:
                payload = b"Deep inside tar.gz: flag{archive_tar_gz_ok}\n"
                ti = tarfile.TarInfo("deep_flag.txt")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))

            zip_path = os.path.join(tmp, "outer.zip")
            with zipfile.ZipFile(zip_path, "w") as zf:
                zf.comment = b"ZIP comment clue: flag{zip_comment_ok}"
                zf.write(targz_path, arcname="nested.tar.gz")

            out_dir = os.path.join(tmp, "out")
            res = run_cli(zip_path, "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            flags = self._all_flag_values(report)
            self.assertIn("flag{zip_comment_ok}", flags)
            self.assertIn("flag{archive_tar_gz_ok}", flags)
            self.assertGreaterEqual(len(report["nodes"]), 3)

    def test_09_documents_pdf_and_docx(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdf_path = os.path.join(tmp, "doc.pdf")
            make_minimal_pdf(pdf_path, "Confidential: flag{pdf_text_ok}")
            out_pdf = os.path.join(tmp, "out_pdf")
            res_pdf = run_cli(pdf_path, "-o", out_pdf)
            self.assertEqual(res_pdf.returncode, 0, res_pdf.stderr)
            rep_pdf = self._load_report(out_pdf)
            self.assertEqual(rep_pdf["nodes"][0]["info"]["subtype"], "pdf")
            self.assertIn("flag{pdf_text_ok}", self._all_flag_values(rep_pdf))
            self.assertTrue(any("Suspicious PDF Objects" in t for t in self._all_finding_titles(rep_pdf)))

            docx_path = os.path.join(tmp, "report.docx")
            make_minimal_docx(docx_path, "Hidden in Word XML: flag{docx_xml_ok}")
            out_docx = os.path.join(tmp, "out_docx")
            res_docx = run_cli(docx_path, "-o", out_docx)
            self.assertEqual(res_docx.returncode, 0, res_docx.stderr)
            rep_docx = self._load_report(out_docx)
            self.assertEqual(rep_docx["nodes"][0]["info"]["subtype"], "docx")
            self.assertIn("flag{docx_xml_ok}", self._all_flag_values(rep_docx))
            self.assertTrue(any("VBA Macro" in t for t in self._all_finding_titles(rep_docx)))

    def test_10_network_pcap_dns_exfil_and_http_flag(self) -> None:
        if not shutil.which("tshark"):
            self.skipTest("tshark not installed")
        with tempfile.TemporaryDirectory() as tmp:
            pcap_path = os.path.join(tmp, "capture.pcap")
            make_pcap_with_dns_and_http(pcap_path)

            out_dir = os.path.join(tmp, "out")
            res = run_cli(pcap_path, "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertEqual(report["nodes"][0]["info"]["category"], "network")
            self.assertIn("flag{pcap_http_ok}", self._all_flag_values(report))
            self.assertTrue(any("DNS Exfiltration" in t for t in self._all_finding_titles(report)))

    def test_11_binary_elf_triage_checksec(self) -> None:
        elf_src = "/usr/bin/true"
        if not os.path.isfile(elf_src):
            self.skipTest("/usr/bin/true not present")
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "mystery_no_ext")
            shutil.copy2(elf_src, target)

            out_dir = os.path.join(tmp, "out")
            res = run_cli(target, "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertEqual(report["nodes"][0]["info"]["category"], "binary")
            self.assertEqual(report["nodes"][0]["info"]["subtype"], "elf")
            self.assertTrue(any("ELF Security Mitigations" in t for t in self._all_finding_titles(report)))

    def test_12_unknown_recovery_header_repair_reverse_and_xor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 12a. Corrupted PNG magic header (zeroed first 8 bytes, IHDR intact)
            png_good = make_png_bytes(16, 16, text_chunks=[(b"Author", b"flag{repaired_png_header_ok}")])
            broken_png = os.path.join(tmp, "broken_header.png")
            with open(broken_png, "wb") as f:
                f.write(b"\x00" * 8 + png_good[8:])
            out_a = os.path.join(tmp, "out_a")
            self.assertEqual(run_cli(broken_png, "--no-bitplanes", "-o", out_a).returncode, 0)
            rep_a = self._load_report(out_a)
            self.assertIn("flag{repaired_png_header_ok}", self._all_flag_values(rep_a))

            # 12b. Byte-reversed ZIP file
            z_tmp = os.path.join(tmp, "orig.zip")
            with zipfile.ZipFile(z_tmp, "w") as zf:
                zf.writestr("note.txt", "flag{reversed_zip_ok}\n")
            rev_file = os.path.join(tmp, "backwards.bin")
            with open(rev_file, "wb") as f:
                f.write(Path(z_tmp).read_bytes()[::-1])
            out_b = os.path.join(tmp, "out_b")
            self.assertEqual(run_cli(rev_file, "-o", out_b).returncode, 0)
            rep_b = self._load_report(out_b)
            self.assertIn("flag{reversed_zip_ok}", self._all_flag_values(rep_b))

            # 12c. Single-byte XOR (0x5A) disguised as .png
            xor_file = os.path.join(tmp, "fake.png")
            plain = b"Secret CTF payload: flag{xor_0x5a_ok} decoded cleanly!"
            with open(xor_file, "wb") as f:
                f.write(bytes(b ^ 0x5A for b in plain))
            out_c = os.path.join(tmp, "out_c")
            self.assertEqual(run_cli(xor_file, "-o", out_c).returncode, 0)
            rep_c = self._load_report(out_c)
            self.assertTrue(rep_c["nodes"][0]["info"]["extension_mismatch"])
            self.assertIn("flag{xor_0x5a_ok}", self._all_flag_values(rep_c))

    def test_13_multilayer_decoder_ciphers_and_encodings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lines = [
                # ROT13
                codecs.encode("flag{rot13_ok}", "rot_13"),
                # Reverse
                "flag{reverse_ok}"[::-1],
                # Base32
                base64.b32encode(b"flag{base32_ok}").decode(),
                # Binary 8-bit
                " ".join(f"{b:08b}" for b in b"flag{bin_ok}"),
                # Hex -> Base64 double layer
                base64.b64encode(b"flag{double_b64_hex_ok}".hex().encode()).decode(),
            ]
            txt_path = os.path.join(tmp, "encoded_bundle.txt")
            with open(txt_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

            out_dir = os.path.join(tmp, "out")
            res = run_cli(txt_path, "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            flags = self._all_flag_values(report)
            for expected in (
                "flag{rot13_ok}",
                "flag{reverse_ok}",
                "flag{base32_ok}",
                "flag{bin_ok}",
                "flag{double_b64_hex_ok}",
            ):
                self.assertIn(expected, flags, f"Missing {expected} in {flags}")

    def test_14_steghide_auto_passphrase_from_filename(self) -> None:
        if not shutil.which("steghide") or not shutil.which("ffmpeg"):
            self.skipTest("steghide or ffmpeg not installed")
        with tempfile.TemporaryDirectory() as tmp:
            # Create a 128x128 JPEG named 'secretkey.jpg' and embed a payload using passphrase 'secretkey'
            png_tmp = os.path.join(tmp, "cover.png")
            jpg_path = os.path.join(tmp, "secretkey.jpg")
            payload_path = os.path.join(tmp, "hidden.txt")
            with open(png_tmp, "wb") as f:
                f.write(make_png_bytes(128, 128))
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", png_tmp, jpg_path], check=True)
            Path(payload_path).write_text("Found via steghide: flag{steghide_auto_crack_ok}\n", encoding="utf-8")

            emb = subprocess.run(
                ["steghide", "embed", "-cf", jpg_path, "-ef", payload_path, "-p", "secretkey", "-f"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            if emb.returncode != 0:
                self.skipTest(f"steghide embed failed: {emb.stderr.decode(errors='ignore')}")

            out_dir = os.path.join(tmp, "out")
            res = run_cli(jpg_path, "--no-bitplanes", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertIn("flag{steghide_auto_crack_ok}", self._all_flag_values(report))
            self.assertTrue(any("Steghide Payload Extracted" in t for t in self._all_finding_titles(report)))

    def test_15_ocr_white_on_dark_flag_and_base64_decode(self) -> None:
        if not shutil.which("tesseract") or not shutil.which("ffmpeg"):
            self.skipTest("tesseract or ffmpeg not installed")
        font_res = subprocess.run(["fc-match", "monospace", "-f", "%{file}"], stdout=subprocess.PIPE, text=True, check=False)
        font_path = font_res.stdout.strip()
        if not font_path or not os.path.isfile(font_path):
            self.skipTest("monospace font not available for drawtext")

        with tempfile.TemporaryDirectory() as tmp:
            b64_flag = base64.b64encode(b"flag{ocr_b64_ok}").decode()
            img_path = os.path.join(tmp, "dark_sign.png")
            # White text on dark background (tests inverted OCR + feeding OCR text into decoder!)
            vf = (
                f"drawtext=fontfile='{font_path}':text='flag\\{{ocr_plain_ok\\}}':fontcolor=white:fontsize=34:x=40:y=60,"
                f"drawtext=fontfile='{font_path}':text='{b64_flag}':fontcolor=white:fontsize=30:x=40:y=140"
            )
            subprocess.run(
                ["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "color=c=black:s=720x240:d=1", "-vf", vf, "-frames:v", "1", img_path],
                check=True,
            )

            out_dir = os.path.join(tmp, "out")
            res = run_cli(img_path, "--no-bitplanes", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            flags = self._all_flag_values(report)
            self.assertIn("flag{ocr_plain_ok}", flags)
            self.assertIn("flag{ocr_b64_ok}", flags)
            art_names = {a["name"] for a in report["nodes"][0]["artifacts"]}
            self.assertIn("ocr_report.txt", art_names)

    def test_16_qr_inverted_cropped_and_base64_decode(self) -> None:
        if not shutil.which("zbarimg") or not shutil.which("qrencode") or not shutil.which("ffmpeg"):
            self.skipTest("zbarimg, qrencode, or ffmpeg not installed")
        with tempfile.TemporaryDirectory() as tmp:
            b64_payload = base64.b64encode(b"flag{qr_inv_crop_b64_ok}").decode()
            raw_qr = os.path.join(tmp, "raw_qr.png")
            inv_qr = os.path.join(tmp, "inv_cropped_qr.png")
            # -m 0 removes quiet zone completely; ffmpeg negate inverts black/white!
            subprocess.run(["qrencode", "-m", "0", "-s", "6", "-o", raw_qr, b64_payload], check=True)
            subprocess.run(["ffmpeg", "-y", "-v", "error", "-i", raw_qr, "-vf", "negate", inv_qr], check=True)

            out_dir = os.path.join(tmp, "out")
            res = run_cli(inv_qr, "--no-bitplanes", "--no-ocr", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            flags = self._all_flag_values(report)
            self.assertIn("flag{qr_inv_crop_b64_ok}", flags)
            art_names = {a["name"] for a in report["nodes"][0]["artifacts"]}
            self.assertIn("qr_report.txt", art_names)

    def test_17_qr_hidden_in_red_bit0_plane(self) -> None:
        if not shutil.which("zbarimg") or not shutil.which("qrencode") or not shutil.which("ffmpeg"):
            self.skipTest("zbarimg, qrencode, or ffmpeg not installed")
        try:
            import numpy as np  # type: ignore
        except ImportError:
            self.skipTest("numpy not installed")

        with tempfile.TemporaryDirectory() as tmp:
            qr_png = os.path.join(tmp, "secret_qr.png")
            subprocess.run(["qrencode", "-m", "4", "-s", "4", "-o", qr_png, "flag{qr_bitplane_ok}"], check=True)

            # Load QR dimensions and pixels via ffprobe/ffmpeg
            probe = subprocess.run(
                ["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "stream=width,height", "-of", "csv=s=x:p=0", qr_png],
                stdout=subprocess.PIPE, text=True, check=True,
            )
            w, h = [int(x) for x in probe.stdout.strip().split("x")]
            raw_rgb = subprocess.run(
                ["ffmpeg", "-v", "error", "-i", qr_png, "-vframes", "1", "-f", "rawvideo", "-pix_fmt", "rgb24", "-"],
                stdout=subprocess.PIPE, check=True,
            ).stdout
            qr_arr = np.frombuffer(raw_rgb, dtype=np.uint8).reshape((h, w, 3))
            qr_bit = (qr_arr[:, :, 0] > 127).astype(np.uint8)

            # Hide QR strictly in Red channel Bit 0 of a uniform gray-blue cover image
            cover = np.full((h, w, 3), [120, 140, 160], dtype=np.uint8)
            cover[:, :, 0] = (cover[:, :, 0] & 0xFE) | qr_bit
            rows = [cover[y].tobytes() for y in range(h)]
            stego_png = os.path.join(tmp, "stego_lsb_qr.png")
            with open(stego_png, "wb") as f:
                f.write(make_png_bytes(w, h, rows=rows))

            out_dir = os.path.join(tmp, "out")
            res = run_cli(stego_png, "--no-ocr", "-o", out_dir)
            self.assertEqual(res.returncode, 0, res.stderr)

            report = self._load_report(out_dir)
            self.assertIn("flag{qr_bitplane_ok}", self._all_flag_values(report))


if __name__ == "__main__":
    unittest.main(verbosity=2)
