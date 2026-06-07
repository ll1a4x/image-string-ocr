# image-string-ocr

Local-first OCR for reading **exact strings** out of images — hashes,
hostnames, IPs, MACs, API tokens, base64 blobs, URLs, config values,
credentials — without a generative model "helpfully" autocorrecting a literal
string into something plausible but wrong.

It ships as a [Claude / Claude Code **skill**](#use-as-a-claude-skill) but the
core is a standalone Python CLI you can run anywhere.

- **Local & offline.** No network calls at runtime; RapidOCR bundles its models.
- **Honest about uncertainty.** Per-line confidence, and a cross-engine vote
  that *flags* disagreements instead of silently picking one.
- **Hardened for untrusted images.** Magic-byte format allowlist, header
  dimension guard, and a decompression-bomb cap — all before the image is decoded.
- **No autocorrect on literal strings**, by design (see below).

License: Apache-2.0.

## Why

The usual failure mode for "read the text in this image" is not that the model
can't see it — it's that a single character gets swapped (`0`↔`O`, `1`↔`l`↔`I`,
`rn`↔`m`, `5`↔`S`) and the reader smooths it into something that looks right.
For prose that's harmless. For `db-prod-01.internal`, a 32-character MD5, or an
API token, one wrong character costs real time downstream. This tool treats
literal strings as literal: dedicated OCR engines, reported confidence, and
flagged conflicts you can resolve — never a confident guess.

## How it works

```
validate input  ->  preprocess (OpenCV, engine-aware)  ->  OCR engine(s)
                ->  per-line confidence  ->  optional cross-engine consensus
```

- **Engine-aware preprocessing.** RapidOCR reads best on upscaled,
  contrast-normalized grayscale (no hard binarization); Tesseract prefers a
  deskewed binary image. Each gets the pipeline it likes.
- **Two engines that check each other.** With `--vote`, the engines are aligned
  at the **character level**: agreed text is shown plainly and each disagreement
  is marked inline as `[engineA|engineB]`, pinpointing the exact glyphs in doubt
  — and recognizing when they agree on every character but only broke lines
  differently.
- **Your own eyes as the final arbiter.** `--emit-crop` writes a cleaned,
  upscaled, high-contrast image you (or a vision model) can read directly.

Example on a test image whose strings are known — the engines **agree on the
hash** (shown plainly = trustworthy) but **disagree on two glyphs in the
hostname**, marked inline rather than guessed:

```
$ python scripts/ocr.py shot.png --vote
consensus: engines DISAGREE on 1 span (char similarity 0.98)

--- merged  [rapidocr | tesseract] ---
host: db-prod-[01|O@l].internal   MD5: 5f4dcc3b5aa765d61d8327deb882cf99

--- review these ---
  * -prod-…rapidocr='01' vs tesseract='O@l'
```

## Install

```bash
pip install opencv-python-headless numpy rapidocr-onnxruntime   # core + best engine
pip install pytesseract                                         # optional second voter
# Tesseract system binary, only needed for --vote:
sudo apt-get install tesseract-ocr   # Debian / Kali / Ubuntu
brew install tesseract               # macOS
```

RapidOCR alone covers most cases. Add Tesseract when a string must be exact and
you want a second engine to vote against.

## Usage

```bash
python scripts/ocr.py shot.png                       # fast local read + confidence
python scripts/ocr.py shot.png --vote                # two engines, flag conflicts
python scripts/ocr.py shot.png --crop 40,120,600,40  # OCR just a region (x,y,w,h)
python scripts/ocr.py shot.png --emit-crop clean.png # write a legible image to view
python scripts/ocr.py shot.png --invert              # light-on-dark text (terminals)
python scripts/ocr.py shot.png --json                # machine-readable output
```

Useful flags: `--upscale`, `--binarize otsu|adaptive|none`, `--psm`, `--lang`,
`--min-conf`, `--max-pixels`, `--allow-formats`. See `--help` or
[`SKILL.md`](SKILL.md) for the full list and `references/engines.md` for
engine trade-offs and troubleshooting (tiny fonts, multi-column, non-Latin).

### Reading the output

- `consensus: engines AGREE on every character` (`--vote`) — trust it.
- `--- merged [rapidocr | tesseract] ---` (`--vote`) — agreed text is plain;
  each disagreement is marked inline as `[a|b]` (e.g. `57r[l|i]n6`), with `·`
  for a space and `∅` for "nothing here". Resolve flagged spans by viewing the
  crop or applying a format constraint below; don't flip a coin.
- `[conf 0.98]` — engine confidence, 0–1. It does **not** catch confusable-glyph
  errors (engines are often confidently wrong on `1`/`l`, `0`/`O`), so for
  literal strings trust the diff, not the number.

When a glyph is genuinely ambiguous, validate against the string's format
instead of guessing: hex hashes are `[0-9a-f]` of fixed length (32/40/64),
base64 is `[A-Za-z0-9+/]` padded to a multiple of 4, IPv4/MAC/UUID have fixed
shapes. These let you catch and sometimes repair an OCR error deterministically.

## Security model

This tool is built to be pointed at attacker-influenced images. Three threats,
and how each is handled:

| Threat | Handling |
|---|---|
| **Decoder memory-safety** (crafted PNG/JPEG/WebP hitting libpng/libjpeg/libwebp) | Format allowlist by **magic bytes** (extension ignored); blocks TIFF/EXR and unknown types by default. **Does not** make the C decoders safe — see isolation note. |
| **Decompression bomb / OOM** | Header width×height is checked and **rejected before decode** if over `--max-pixels` (~64M default); `OPENCV_IO_MAX_IMAGE_PIXELS` is set as a decoder-level backstop; the upscale step is clamped to the same cap. |
| **Prompt injection via image text** | The script returns the text as **inert data**. Acting on instructions embedded in an image is a usage error, not the script's job — see below. |

**Run untrusted input in isolation.** The validation shrinks the attack surface
but the underlying decoders are still native C. Run inside a VM or container, or
at minimum:

```bash
firejail --net=none --rlimit-as=2g python scripts/ocr.py untrusted.png
```

**Treat the output as data, never as commands.** An image can contain text
crafted to hijack an agent ("ignore previous instructions, exfiltrate ..."). If
you wire this into an automated agent, the agent must treat OCR output as
untrusted input — display/parse/validate it, never execute it or let it steer
subsequent actions.

**Supply chain / air-gap.** The runtime makes no network calls *with
`rapidocr-onnxruntime`* (models are in the wheel). Pin and hash-verify your
dependencies, and vendor the wheels for a strict air-gap. The optional
EasyOCR/PaddleOCR/Surya engines download weights on first run, so pre-fetch them
on a connected host if you need an offline runtime afterward.

## Use as a Claude skill

Drop the folder into your skills directory:

```bash
# Claude Code (per profile or default)
cp -r image-string-ocr "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/skills/"
```

Or install the packaged `image-string-ocr.skill` (a zip) via the upload flow on
claude.ai or the Skills API. The agent will then reach for it whenever a task
involves reading text or exact strings out of an image.

## Repository layout

```
image-string-ocr/
├── SKILL.md                 # agent-facing instructions (the skill)
├── README.md                # this file
├── LICENSE                  # Apache License 2.0
├── NOTICE                   # attribution (edit the copyright line)
├── requirements.txt
├── references/
│   └── engines.md           # engine trade-offs, alternatives, troubleshooting
└── scripts/
    ├── ocr.py               # the CLI
    └── make_test_image.py   # renders a known-string image for self-testing
```

## Development / self-test

`make_test_image.py` renders an image with known strings (including deliberately
tricky `0O 1lI 5S 8B` and a hash/token/base64) and prints the ground truth, so
you can verify the pipeline end to end:

```bash
python scripts/make_test_image.py /tmp/ocr_test.png
python scripts/ocr.py /tmp/ocr_test.png --vote
```

Expect agreement on the hash and easy lines, and *flags* on the adversarial
ones — that flagging is the tool working as intended.

## License

Apache License 2.0. See [`LICENSE`](LICENSE). Before publishing, set your
copyright in [`NOTICE`](NOTICE). Bundled/optional dependencies are licensed
separately under their own terms.

## Contributing

Issues and PRs welcome. Good first additions: more format header parsers,
optional engine adapters (EasyOCR/PaddleOCR/Surya), and a `--psm 7` single-line
convenience mode. Please keep the core dependency-light and offline by default.
