"""Export app icons from assets/ncp_icon.png with Pillow."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
import struct

from PIL import Image


ASSETS = Path(__file__).resolve().parents[1] / "assets"
PNG_SIZES = (16, 20, 24, 32, 40, 48, 80)
ICO_SIZES = (16, 20, 24, 32, 40, 48, 64, 96, 128, 256)


def dib_frame(image: Image.Image) -> bytes:
    """Use a 32-bit DIB for the frames Explorer and the tray load at small sizes."""
    width, height = image.size
    flipped = image.transpose(Image.Transpose.FLIP_TOP_BOTTOM)
    pixels = flipped.tobytes("raw", "BGRA")
    header = struct.pack("<IiiHHIIiiII", 40, width, height * 2, 1, 32, 0, len(pixels), 0, 0, 0, 0)
    mask = flipped.getchannel("A").point(lambda value: 255 if value == 0 else 0, "1").tobytes()
    mask_bytes = (width + 7) // 8
    mask_stride = ((width + 31) // 32) * 4
    padded_mask = b"".join(
        mask[offset:offset + mask_bytes].ljust(mask_stride, b"\x00")
        for offset in range(0, len(mask), mask_bytes)
    )
    return header + pixels + padded_mask


def png_frame(image: Image.Image) -> bytes:
    data = BytesIO()
    image.save(data, format="PNG", optimize=True)
    return data.getvalue()


def write_ico(frames: dict[int, Image.Image]) -> None:
    offset = 6 + 16 * len(frames)
    directory = bytearray(struct.pack("<HHH", 0, 1, len(frames)))
    images = []
    for size, image in frames.items():
        frame = dib_frame(image) if size <= 48 else png_frame(image)
        dimension = size % 256
        directory.extend(struct.pack("<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(frame), offset))
        images.append(frame)
        offset += len(frame)
    (ASSETS / "nocensorspeak.ico").write_bytes(directory + b"".join(images))


def main() -> None:
    with Image.open(ASSETS / "ncp_icon.png") as source:
        master = source.convert("RGBA")
    if master.width != master.height:
        raise ValueError("The icon artwork must be square")
    # Clear barely visible pixels left outside the cutout before resizing.
    master.putalpha(master.getchannel("A").point(lambda value: value if value >= 4 else 0))

    sizes = sorted(set(PNG_SIZES) | set(ICO_SIZES) | {1024})
    scaled = {size: master.resize((size, size), Image.Resampling.LANCZOS) for size in sizes}
    scaled[1024].save(ASSETS / "app-icon.png", optimize=True)
    scaled[256].save(ASSETS / "logo.png", optimize=True)
    for size in PNG_SIZES:
        scaled[size].save(ASSETS / f"app-icon-{size}-{size}.png", optimize=True)
    write_ico({size: scaled[size] for size in ICO_SIZES})


if __name__ == "__main__":
    main()
