# ctf-triage

**File-driven, recursive, offline CTF triage & forensics automation toolkit.**

Instead of trusting file extensions, `ctf-triage` starts every file the way a CTF player does on Linux: `file` + magic bytes + Shannon entropy. From there it dispatches parallel, type-specific analyzers, recursively feeds every extracted or recovered artifact back into the pipeline (with SHA-256 deduplication and depth/size guards), and outputs a terminal summary, `FOUND_FLAGS.txt`, `report.json`, and a zero-dependency interactive dark-mode HTML dashboard (`index.html`).

---

## Highlights

- **Magic-Byte & `file`-Driven Routing:** Detects extension mismatches (e.g. a ZIP or XOR-encrypted blob disguised as `.png`) and routes by actual file content.
- **Recursive Triage Engine:** Extracted payloads (`JPG -> ZIP -> WAV -> spectrogram`, `PNG -> trailing ZIP -> Base64/Hex`) are automatically re-identified and analyzed up to `--depth` (default `4`).
- **Broken / Unknown (`data`) File Recovery:** Repairs corrupted PNG/JPEG magic headers, tests full-file byte reversal, scores all 255 single-byte XOR keys, and carves embedded signatures.
- **Image & Stego:** PNG IHDR CRC32 dimension brute-force repair (`fixed_dimensions.png`), `tEXt`/`zTXt`/`iTXt` chunk dump, `IEND`/JPEG `EOI` trailing data carving, JPEG SOF vs. EXIF dimension repair, `zsteg`, smart `steghide`/`stegseek`, GIF frame delay stego, RGBA 0–7 bit-planes with Stegsolve-style keyboard/zoom HTML viewer, and 1D visual Morse detection.
- **OCR & CTF-Hardened QR Reader:**
  - **OCR (`tesseract`):** Scans original, repaired, inverted (light-on-dark), and audio spectrogram images (`--deep-ocr` extends to all bit-planes and GIF/video frames).
  - **QR/Barcode (`zbarimg`):** Scans original images, all 0–7 bit-planes, GIF/video frames, and spectrograms—automatically retrying with **quiet-zone white padding** and **color inversion** for cropped or white-on-black CTF QR codes.
  - Both OCR and QR outputs automatically feed into flag scanning, password harvesting, and the multi-layer decoder.
- **Audio & Video:** `ffmpeg` spectrograms, pure-Python PCM WAV LSB extraction, video metadata/frame sampling, and recursive audio track extraction.
- **Archives & Documents:** ZIP (comments + smart/time-bounded password cracking), TAR, GZIP, BZIP2, XZ, 7z/RAR, PDF (`pdfinfo`, `pdftotext`, `pdfimages`, suspicious `/JavaScript`/`/OpenAction` tags), and Office OOXML (`docx`/`xlsx`/`pptx` XML text, media, `vbaProject.bin` macro alerts).
- **Network & Binary Triage:** PCAP/PCAPNG via `tshark` (protocol hierarchy, DNS exfiltration detection, HTTP requests & exported HTTP objects) and ELF/PE triage (`readelf` checksec: PIE/NX/RELRO/Canary, interesting symbols, UPX/PyInstaller/.NET packer checks).
- **Multi-Layer Decoder (Mini-CyberChef):** Up to 3 chained decoding layers across Base64, Base32, Hex, 8-bit Binary, URL, Morse, ROT13, `reverse -> rot13`, Caesar, Atbash, and Reverse, plus embedded file carving.
- **Smart Flag Detection:** Automatically scans every tool output (strings, EXIF, OCR, QR, PCAP, XOR, multi-layer decoder) for common CTF prefixes (`flag`, `ctf`, `picoctf`, `htb`, `thm`, etc.) in both `prefix{...}` and `prefix(...)` formats, plus a noise-filtered generic `WORD{...}` fallback and custom `-f/--flag-prefix` support.

---

## Quick Start

```bash
git clone https://github.com/<your-username>/ctf-triage.git
cd ctf-triage

# 1. Check which optional system tools are installed on your machine
python3 ctftriage.py --check

# 2. Run directly without installing
python3 ctftriage.py challenge_file

# 3. (Optional) Install as a global `ctftriage` CLI command
pip install -e .
ctftriage challenge_file
```

---

## Requirements & Missing Tools Policy

**`ctf-triage` has zero hard dependencies beyond Python 3.10+.**

- If an external system tool (such as `zsteg`, `tshark`, `tesseract`, or `zbarimg`) is **not installed**, `ctf-triage` **will not crash**. It skips only that specific step, notes it in the report, and runs every other built-in and available analyzer.
- Run `python3 ctftriage.py --check` at any time to see a color-coded status table (`OK` / `MISSING`) along with install hints for every tool.

### Python Dependencies (Optional)
Core triage works with the Python standard library alone. Installing `numpy` (and optionally `pillow`) enables fast RGBA 0–7 bit-planes, visual Morse detection, and QR quiet-zone/inversion preprocessing:

```bash
pip install -r requirements.txt
```

### System Tools (Recommended for Full Coverage)

#### Kali Linux / Debian / Ubuntu (`apt`)
```bash
sudo apt update
sudo apt install -y \
  file binutils libimage-exiftool-perl binwalk steghide pngcheck \
  ffmpeg tshark poppler-utils unzip p7zip-full fcrackzip john \
  zbar-tools tesseract-ocr ruby

# zsteg (Ruby gem)
sudo gem install zsteg
```

#### Arch Linux / CachyOS (`pacman`)
```bash
sudo pacman -S --needed \
  file binutils perl-image-exiftool binwalk steghide \
  ffmpeg wireshark-cli poppler unzip p7zip john \
  zbar tesseract tesseract-data-eng ruby

# zsteg (Ruby gem)
gem install zsteg

# Optional AUR tools: stegseek, fcrackzip, pngcheck
# paru -S stegseek fcrackzip pngcheck
```

#### macOS (`brew`)
```bash
brew install \
  exiftool binwalk ffmpeg wireshark poppler p7zip \
  john zbar tesseract

gem install zsteg
```

### Built-in vs. External Tool Coverage

| Capability | Works Without External Tools? | Enhanced By |
|---|---|---|
| Magic bytes, Shannon entropy, extension mismatch | Yes (built-in) | `file` |
| PNG IHDR CRC32 repair, `tEXt`/`zTXt`/`iTXt`, `IEND` trailing | Yes (built-in) | `pngcheck` |
| JPEG `EOI` trailing, SOF vs. EXIF check | Yes (built-in) | `exiftool` |
| Broken header repair, byte reverse, 255-key XOR, carving | Yes (built-in) | `binwalk` |
| ZIP/TAR/GZ/BZ2/XZ extraction & ZIP comment/crack | Yes (built-in) | `fcrackzip`, `7z`, `rockyou.txt` |
| Office OOXML (`docx`/`xlsx`/`pptx`) & macro detection | Yes (built-in) | — |
| WAV PCM LSB extraction | Yes (built-in) | `ffmpeg` (spectrogram) |
| Multi-layer decoder (Base64/32, Hex, Bin, ROT/Caesar/Morse) | Yes (built-in) | — |
| RGBA 0–7 bit-planes & visual 1D Morse | `numpy` + (`pillow` or `ffmpeg`) | `pillow` / `ffmpeg` |
| OCR text extraction | Requires `tesseract` | `tesseract` |
| QR / Barcode scanning (normal, inverted, cropped, bit-planes) | Requires `zbarimg` | `zbarimg` |
| PNG/BMP deep LSB/MSB & JPEG/WAV steghide | Requires `zsteg` / `steghide` | `zsteg`, `steghide`, `stegseek` |
| PCAP / PCAPNG network triage | Requires `tshark` | `tshark` |
| ELF checksec & symbol triage | Packer check built-in | `readelf`, `objdump` |
| PDF text & embedded images | Raw `/JS`/`/OpenAction` built-in | `pdfinfo`, `pdftotext`, `pdfimages` |

---

## CLI Usage & Examples

```bash
# Basic triage (auto-creates <filename>_<timestamp>_triage/)
python3 ctftriage.py mystery.bin

# Specify custom CTF flag prefix(es)
python3 ctftriage.py challenge.png -f SiberVatan -f MYCTF

# Provide a known/suspected password or custom wordlist
python3 ctftriage.py locked.zip -p "secret123"
python3 ctftriage.py photo.jpg -w /usr/share/wordlists/rockyou.txt

# Deep mode: zsteg -a + OCR across all bit-planes & video/GIF frames
python3 ctftriage.py challenge.png --deep-zsteg --deep-ocr

# Fast mode: skip bit-planes, OCR, or QR scanning
python3 ctftriage.py large.png --no-bitplanes --no-ocr --no-qr

# Open the interactive HTML dashboard automatically when done (use -v for step-by-step progress)
python3 ctftriage.py challenge.png --open -v
```

### CLI Options

| Flag | Default | Description |
|---|---|---|
| `-o, --output <dir>` | `<name>_<ts>_triage` | Custom output directory for reports & extracted files |
| `-f, --flag-prefix <str>` | built-in list | Custom CTF flag prefix (repeatable, e.g. `-f SiberVatan -f MYCTF`) |
| `-p, --password <str>` | — | Known/suspected password tried first on encrypted ZIP/7z/steghide |
| `-w, --wordlist <path>` | `rockyou.txt` (if found) | Custom wordlist for time-bounded cracking |
| `--depth <n>` | `4` | Max recursive extraction depth (`0` disables recursion) |
| `--max-files <n>` | `40` | Max total files analyzed across the recursive tree |
| `--max-size <mb>` | `100` | Max single file size (MB) before skipping |
| `--crack-timeout <sec>` | `15` | Timeout in seconds for password cracking attempts |
| `--deep-zsteg` | off | Run `zsteg -a` (all LSB/MSB combinations; slower) |
| `--deep-ocr` | off | Also run OCR on all generated bit-planes & GIF/video frames |
| `--no-bitplanes` | off | Skip RGBA 0–7 bit-plane generation |
| `--no-ocr` | off | Disable `tesseract` OCR scanning |
| `--no-qr` | off | Disable `zbarimg` QR/barcode scanning |
| `--open` | off | Automatically open `index.html` in your browser when done |
| `-v, --verbose` | off | Print step-by-step progress while analyzing |
| `--check` | — | Check installed system tools, Python libs, and wordlists |
| `--version` | — | Show version and exit |

### Output Layout
```text
<target>_<timestamp>_triage/
├── index.html          # Interactive dark-mode dashboard + keyboard/zoom bit-plane viewer
├── report.json         # Full machine-readable recursive tree & findings
├── FOUND_FLAGS.txt     # Quick-glance summary of matched flags & high-signal findings
└── nodes/
    ├── node_00_<file>/ # Reports, bit_planes/, extracted artifacts for root file
    └── node_01_<file>/ # Recursively analyzed child artifacts
```

---

## Running Tests

The repository includes a 17-test end-to-end suite that generates real CTF fixtures and verifies actual CLI outputs (`report.json`, `FOUND_FLAGS.txt`, `index.html`):

```bash
python3 -m unittest discover -s tests -v
```

---

## License

MIT — see [LICENSE](LICENSE).
