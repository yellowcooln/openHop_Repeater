"""Generate tray ICOs from the matching standalone RepeaterUI tree (Pillow 13)."""

import argparse
import hashlib
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter

MARK = "src/assets/logo/openhop_transparent_trim.png"
SOURCE_SHA256 = "a31505b6146bb14342bedd720b0ae8776b729204eb94f3c9238c24f7f6b1eead"
SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)
COLOURS = {
    "green": "#27d169",
    "yellow": "#ffdc28",
    "red": "#f53746",
    "orange": "#ff871a",
    "gray": "#9aa6b8",
}


def build(ui: Path, destination: Path) -> None:
    source = ui / MARK
    if hashlib.sha256(source.read_bytes()).hexdigest() != SOURCE_SHA256:
        raise ValueError("Rabbit source changed; review the crop and taskbar-size previews")
    # The mark and wordmark are separated by transparent rows. Keep the
    # original gradient and proportions, without text at notification size.
    with Image.open(source) as image:
        rabbit = image.convert("RGBA").crop((212, 233, 1432, 963))
    rabbit.thumbnail((472, 300), Image.Resampling.LANCZOS)
    mark = Image.new("RGBA", (512, 512))
    mark.alpha_composite(rabbit, (19, 194))
    # A fine navy keyline keeps the white rabbit visible on a light taskbar.
    base = Image.new("RGBA", mark.size, "#101c35")
    base.putalpha(mark.getchannel("A").filter(ImageFilter.MaxFilter(29)))
    base.alpha_composite(mark)
    destination.mkdir(parents=True, exist_ok=True)
    for colour, fill in COLOURS.items():
        icon = base.copy()
        draw = ImageDraw.Draw(icon)
        draw.ellipse((308, 4, 508, 204), fill="#f8fafc")
        draw.ellipse((318, 14, 498, 194), fill="#101c35")
        draw.ellipse((335, 31, 481, 177), fill=fill)
        icon.save(destination / f"{colour}.ico", sizes=[(n, n) for n in SIZES])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ui", type=Path)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    build(args.ui, args.destination)
