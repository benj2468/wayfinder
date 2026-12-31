"""The build step that gives each stylesheet and script link a content hash.

wayfndr.dev's Cloudflare zone caches CSS and JS at the edge (cache level
"aggressive") and tells browsers to keep them for four hours, but it does not
cache the HTML. A deploy that changed both therefore served the new page with
the old stylesheet until the cache expired. A `?v=<hash>` query makes every
new version of an asset a new URL, so no cache can pair a page with a stale
copy, and an unchanged asset keeps its URL and stays cached.
"""

import hashlib
import importlib.util
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent.parent
_SPEC = importlib.util.spec_from_file_location(
    "stamp_assets", _ROOT / "scripts" / "stamp-assets.py"
)
stamp_assets = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(stamp_assets)


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[: stamp_assets.HASH_LEN]


@pytest.fixture
def site(tmp_path):
    (tmp_path / "styles.css").write_bytes(b"body{}")
    (tmp_path / "sim").mkdir()
    (tmp_path / "sim" / "lab.js").write_bytes(b"run()")
    return tmp_path


def test_local_stylesheet_and_script_get_their_content_hash(site):
    page = site / "index.html"
    page.write_text(
        '<link rel="stylesheet" href="/styles.css" />\n'
        '<script src="/sim/lab.js" defer></script>\n'
    )
    stamp_assets.stamp_site(site)
    assert page.read_text() == (
        f'<link rel="stylesheet" href="/styles.css?v={_digest(b"body{}")}" />\n'
        f'<script src="/sim/lab.js?v={_digest(b"run()")}" defer></script>\n'
    )


def test_pages_in_subdirectories_are_stamped(site):
    page = site / "sim" / "index.html"
    page.write_text('<script src="/sim/lab.js"></script>')
    stamp_assets.stamp_site(site)
    assert f"/sim/lab.js?v={_digest(b'run()')}" in page.read_text()


def test_the_hash_follows_the_content(site):
    page = site / "index.html"
    page.write_text('<link href="/styles.css">')
    stamp_assets.stamp_site(site)
    first = page.read_text()
    (site / "styles.css").write_bytes(b"body{color:red}")
    page.write_text('<link href="/styles.css">')
    stamp_assets.stamp_site(site)
    assert page.read_text() != first


def test_other_links_are_left_alone(site):
    html = (
        '<a href="/sim/">Lab</a>\n'
        '<link rel="icon" href="/favicon.svg">\n'
        '<a href="https://example.com/x.js">x</a>\n'
    )
    page = site / "index.html"
    page.write_text(html)
    stamp_assets.stamp_site(site)
    assert page.read_text() == html


def test_a_missing_asset_fails_the_build(site):
    (site / "index.html").write_text('<script src="/gone.js"></script>')
    with pytest.raises(stamp_assets.StampError, match="gone.js"):
        stamp_assets.stamp_site(site)
