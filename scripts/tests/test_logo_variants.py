"""The dark-background logo variant is the mark recoloured, nothing more.

`assets/logo/wayfinder-mark-dark.svg` exists only because an `<img>` cannot
recolour an SVG for a dark page (the README's `<picture>` swaps files
instead). A second copy of the geometry can drift from the first, so this
pins it: the two files must be identical once their fills are set aside, and
the dark one must use the ink and dot the favicon's dark rule uses.
"""

import re
from pathlib import Path

LOGO = Path(__file__).resolve().parent.parent.parent / "assets" / "logo"
FILL = re.compile(r'fill="[^"]*"')


def test_dark_variant_has_the_marks_exact_geometry():
    mark = (LOGO / "wayfinder-mark.svg").read_text()
    dark = (LOGO / "wayfinder-mark-dark.svg").read_text()
    assert FILL.sub("", mark) == FILL.sub("", dark)


def test_dark_variant_uses_the_icons_dark_colours():
    dark = (LOGO / "wayfinder-mark-dark.svg").read_text()
    icon = (LOGO / "wayfinder-icon.svg").read_text()
    assert FILL.findall(dark) == ['fill="#F2F2F2"', 'fill="#E8483F"']
    assert "#F2F2F2" in icon.upper() and "#E8483F" in icon.upper()
