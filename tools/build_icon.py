"""Draws Sarab's icon: a sun above the horizon and its mirage below. Writes tools/app/sarab.ico.

    python tools/build_icon.py
"""
import struct
import zlib
from pathlib import Path

SAND, SUN, GLOW = (247, 233, 208), (154, 79, 18), (224, 150, 72)
SIZES, FINE = (16, 24, 32, 48, 64, 128, 256), 4         # FINE: points per pixel in each direction, for smooth edges


def colour(x, y):
    """The colour at a point, both from 0 to 1. None is see-through."""
    r = 0.2                                             # rounded corners
    dx, dy = max(r - x, x - 1 + r, 0), max(r - y, y - 1 + r, 0)
    if dx * dx + dy * dy > r * r:
        return None
    in_sun = (x - 0.5) ** 2 + (y - 0.5) ** 2 < 0.33 ** 2
    if y < 0.5:
        return SUN if in_sun else SAND
    if in_sun and int((y - 0.5) / 0.055) % 2 == 1:      # the mirage: the same sun, cut into strips
        return GLOW
    return SAND


def png(size):
    rows = b""
    for j in range(size):
        rows += b"\0"
        for i in range(size):
            points = [colour((i + (a + .5) / FINE) / size, (j + (b + .5) / FINE) / size)
                      for a in range(FINE) for b in range(FINE)]
            seen = [p for p in points if p]
            rows += bytes([*(sum(p[k] for p in seen) // len(seen) if seen else 0 for k in range(3)),
                           255 * len(seen) // len(points)])

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def ico():
    images = [png(s) for s in SIZES]
    head, at = struct.pack("<HHH", 0, 1, len(images)), 6 + 16 * len(images)
    for size, image in zip(SIZES, images, strict=True):
        head += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(image), at)
        at += len(image)
    return head + b"".join(images)


if __name__ == "__main__":
    path = Path(__file__).with_name("app") / "sarab.ico"
    path.write_bytes(ico())
    print(f"{path}: {path.stat().st_size} bytes")
