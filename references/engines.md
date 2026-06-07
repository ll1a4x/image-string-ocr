# Engines & troubleshooting

Loaded only when you need it. The bundled `scripts/ocr.py` uses RapidOCR and
Tesseract; the rest below are options for harder inputs.

## Engine trade-offs

| Engine | Install | Egress | Strengths | Weaknesses |
|---|---|---|---|---|
| **RapidOCR** (onnxruntime) | `pip install rapidocr-onnxruntime` | none (models bundled) | fast, good on screenshots, per-line confidence, no system deps | weaker on heavy skew / very stylized fonts |
| **Tesseract** | `pip install pytesseract` + `tesseract` binary | none | mature, great as a second voter, many languages | needs clean binarized input; poor on noisy/low-res |
| **EasyOCR** | `pip install easyocr` (pulls torch) | downloads models on first run, then offline | robust on natural scenes, many scripts | heavy (torch), slower, larger footprint |
| **PaddleOCR** | `pip install paddleocr paddlepaddle` | downloads models first run | strong accuracy, good layout/structure | heavy install, version-finicky |
| **Surya** | `pip install surya-ocr` | downloads weights first run | excellent layout + reading order on dense docs | GPU-friendly, heavier |
| **GOT-OCR2.0** | model-based (HF) | downloads weights | very robust OCR, formulas/tables | a model, not a tiny lib |

Rule of thumb: **RapidOCR first**, add **Tesseract** for voting on critical
strings. Reach for EasyOCR/PaddleOCR/Surya only when both stumble on a hard
image (scene text, dense multi-column, non-Latin). For models that download
weights, pre-fetch them once on a connected host if you need a strict
air-gapped runtime afterward.

## Local VLM path (prose only)

For dense or contextual text — not literal strings — a local vision-language
model can outperform classic OCR because it reasons about meaning. Run it on
the user's **own** OpenAI-compatible endpoint so nothing leaves the host:

- **Qwen-VL** (Qwen2.5-VL / Qwen3-VL), **InternVL**, **MiniCPM-V** — all have
  MLX or GGUF builds and serve over an OpenAI-compatible `/v1` API.
- Feed it the `--emit-crop` image (upscaled, high-contrast) for best results.
- Keep the prompt literal: ask it to transcribe exactly, preserve spacing, and
  mark anything it cannot read as `[?]` rather than guessing.
- **Still cross-check any literal string against a dedicated engine.** A VLM
  will confidently normalize `O`→`0` or expand an abbreviation; that is the
  autocorrection risk the main skill is built to avoid.

## Troubleshooting

- **Light text on dark background** (terminals, dark IDEs): the script
  auto-inverts dark images; force it with `--invert` if needed.
- **Tiny UI text**: bump `--upscale 3.0` or `4.0`. Most screenshot OCR misses
  are just resolution — engines like ~300 DPI-equivalent input.
- **Uneven lighting / photographed screen**: `--binarize adaptive` for the
  Tesseract pass; consider `--denoise`.
- **One known line**: crop tight with `--crop x,y,w,h` and use `--psm 7`
  (single line) for Tesseract — fewer layout mistakes.
- **Multi-column / tables**: classic OCR may interleave columns. Crop each
  column separately, or use a layout-aware engine (Surya, PaddleOCR structure).
- **Non-Latin scripts**: pass the right language — RapidOCR has CJK/most-Latin
  models; Tesseract needs the matching language pack
  (`apt-get install tesseract-ocr-<lang>`), e.g. `--lang deu`, `--lang jpn`.
- **Engines disagree and viewing is still ambiguous**: the pixels may not
  contain enough information. Use format constraints (hash/base64/IP) to
  validate, or ask for a higher-resolution source or the selectable text.
- **`TesseractNotFoundError`**: the Python package is installed but the system
  binary is not — install `tesseract-ocr` (see the install table above).
