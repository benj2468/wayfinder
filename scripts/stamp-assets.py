#!/usr/bin/env python3
"""Give every local stylesheet and script link in a built site a content hash.

Usage: scripts/stamp-assets.py <site-dir>

Rewrites each `href="/x.css"` and `src="/x.js"` in the site's HTML files to
`/x.css?v=<hash>`, where the hash is of the file's bytes as built. A new
version of an asset becomes a new URL, so neither Cloudflare's edge cache nor
a browser can serve a page with a stale copy of it. Without this, the
redesign deploy served new HTML with the old stylesheet: Cloudflare's edge
keeps CSS and JS, but not HTML, across a deploy for `_headers`' lifetime.

Only root-relative links are touched; an asset they name that does not exist
fails the build, the same broken link a browser would otherwise find.
Modules a script imports itself (all of the sandbox's) are not reached:
`www/_headers` serves /sim/sandbox/* with no-cache for that reason.
"""

import hashlib
import re
import sys
from pathlib import Path

HASH_LEN = 10

_LINK = re.compile(r'\b(href|src)="(/[^"?#]+\.(?:css|js))"')


class StampError(Exception):
    """An HTML file links an asset the built site does not contain."""


def stamp_site(site: Path) -> None:
    """Rewrite every HTML file under `site` in place."""
    digests: dict[str, str] = {}

    def digest(url: str) -> str:
        if url not in digests:
            asset = site / url.lstrip("/")
            if not asset.is_file():
                raise StampError(f"{url} is linked but not in the built site")
            digests[url] = hashlib.sha256(asset.read_bytes()).hexdigest()[:HASH_LEN]
        return digests[url]

    for page in sorted(site.rglob("*.html")):
        html = page.read_text()
        stamped = _LINK.sub(
            lambda m: f'{m[1]}="{m[2]}?v={digest(m[2])}"',
            html,
        )
        if stamped != html:
            page.write_text(stamped)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    try:
        stamp_site(Path(sys.argv[1]))
    except StampError as err:
        print(f"stamp-assets: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
