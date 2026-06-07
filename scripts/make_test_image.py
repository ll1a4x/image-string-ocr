#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
make_test_image.py - render an image with KNOWN strings so you can verify the
OCR pipeline end to end (including characters that commonly get misread).

    python make_test_image.py /tmp/ocr_test.png
    python ocr.py /tmp/ocr_test.png --vote

The ground-truth strings are printed to stdout so you can diff them against
what ocr.py returns. Includes a small-font, low-contrast block on purpose.
"""
import sys

GROUND_TRUTH = [
    "admin",
    "rn vs m: corner",          # rn/m confusion
    "0O 1lI 5S 8B",             # zero/O, one/l/I, five/S, eight/B
    "host: db-prod-01.internal",
    "MD5: 5f4dcc3b5aa765d61d8327deb882cf99",
    "tok: ghp_AbC0dEf1Gh2iJk3lMn4Op5Qr6St7Uv",
    "base64: aHR0cHM6Ly9leGFtcGxlLmNvbS9hZG1pbg==",
]


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ocr_test.png"
    try:
        from PIL import Image, ImageDraw, ImageFont
    except ImportError:
        sys.exit("Pillow needed for the test image:  pip install pillow")

    W, H = 1000, 420
    img = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(img)

    def font(size):
        for name in ("DejaVuSansMono.ttf", "DejaVuSans.ttf"):
            try:
                return ImageFont.truetype(name, size)
            except Exception:
                continue
        return ImageFont.load_default()

    y = 20
    for i, line in enumerate(GROUND_TRUTH):
        size = 26 if i < 5 else 20
        color = (0, 0, 0) if i < 6 else (120, 120, 120)   # last line low-contrast
        d.text((24, y), line, fill=color, font=font(size))
        y += size + 18

    img.save(out)
    print("wrote:", out)
    print("ground truth:")
    for line in GROUND_TRUTH:
        print("   ", line)


if __name__ == "__main__":
    main()
