#!/usr/bin/env python3
"""Regenerate the checked-in ICO directly from the canonical SVG.

Optional asset-development tools: CairoSVG, Pillow, zopfli (not build/runtime deps).
"""
import io
import struct
from pathlib import Path

import cairosvg
from PIL import Image
from zopfli.png import optimize

SIZES = (16, 32, 48, 256)


def generate(source: Path, output: Path, sizes=SIZES) -> None:
    frames = []
    for size in sizes:
        raw = cairosvg.svg2png(url=str(source), output_width=size, output_height=size)
        with Image.open(io.BytesIO(raw)) as image:
            png = io.BytesIO()
            image.convert("RGBA").save(png, format="PNG")
        frames.append(optimize(png.getvalue(), num_iterations=5))
    offset = 6 + 16 * len(frames)
    directory = bytearray(struct.pack("<HHH", 0, 1, len(frames)))
    for size, frame in zip(sizes, frames):
        directory.extend(struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(frame), offset))
        offset += len(frame)
    output.write_bytes(directory + b"".join(frames))


if __name__ == "__main__":
    brand = Path(__file__).resolve().parents[1] / "assets" / "brand"
    generate(brand / "app-icon.svg", brand / "app-icon.ico")
    generate(brand / "tray-degraded.svg", brand / "tray-degraded.ico", (16, 32, 48))
