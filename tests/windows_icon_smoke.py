"""Build-time checks for the notification-area art. Pillow is not a runtime dependency."""

import os
from pathlib import Path

from PIL import Image


def test_installer_icons():
    root = Path(os.environ["OPENHOP_TEST_ICONS"])
    colours = {
        "green": (39, 209, 105),
        "yellow": (255, 220, 40),
        "red": (245, 55, 70),
        "orange": (255, 135, 26),
        "gray": (154, 166, 184),
    }
    for colour, rgb in colours.items():
        with Image.open(root / (colour + ".ico")) as image:
            assert image.ico.sizes() == {(n, n) for n in (16, 20, 24, 32, 40, 48, 64, 128, 256)}
            for size in image.ico.sizes():
                icon = image.ico.getimage(size).convert("RGBA")
                n = size[0]
                assert icon.getpixel((0, 0))[3] == 0
                centre = icon.getpixel((int(n * 0.80), int(n * 0.20)))
                assert (
                    centre[3] > 245
                    and max(abs(c - a) for c, a in zip(centre, rgb, strict=False)) <= 12
                )
                assert icon.crop((0, n // 3, n, n)).getbbox()
