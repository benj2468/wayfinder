#!/usr/bin/env python3
"""Serve the landing page locally and reload the browser whenever it changes.

For editing: save `www/content.md` (or any file under `www/`, the logo, or the
build scripts) and every open tab reloads with the result. The site is rebuilt
whole with `scripts/build-site.sh` on each change, which takes well under a
second, so there is no incremental logic to get wrong.

If a rebuild fails (a typo'd key in content.md, say), the last good build stays
up, the error is printed here, and the open tabs show it in a banner until the
next save fixes it.

The reload hook is injected into HTML responses by this server only. It is
never in the built site: the published page's CSP forbids inline scripts, and
production has no reload endpoint to talk to anyway.

Standard library only, like the rest of the site's tooling.

Usage: scripts/site-dev.py [port]          (default 8899; or `just site-dev`)
"""

from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "dist" / "site-dev"
WATCH = [
    ROOT / "www",
    ROOT / "assets" / "logo",
    ROOT / "scripts" / "build-site.sh",
    ROOT / "scripts" / "render-site.py",
]

# A preview, not a release: build without the sandbox's wasm module if it has
# not been built, and with whatever simulation results are checked in.
ENV = {**os.environ, "SIM_ALLOW_STALE": "1", "SANDBOX_OPTIONAL": "1"}

RELOAD_JS = b"""(() => {
  let seen = null;
  const banner = document.createElement("pre");
  banner.setAttribute("style",
    "position:fixed;left:0;right:0;bottom:0;margin:0;padding:12px 16px;z-index:99999;" +
    "background:#d43735;color:#fff;font:13px/1.4 ui-monospace,monospace;white-space:pre-wrap;display:none");
  document.documentElement.append(banner);
  const tick = async () => {
    try {
      const r = await fetch("/__dev/state", { cache: "no-store" });
      const s = await r.json();
      if (seen !== null && s.version !== seen) return location.reload();
      seen = s.version;
      banner.textContent = s.error ? "site build failed:\\n" + s.error : "";
      banner.style.display = s.error ? "block" : "none";
    } catch (_) { /* server restarting; try again */ }
    setTimeout(tick, 400);
  };
  tick();
})();
"""

state = {"version": 0, "error": ""}
lock = threading.Lock()


def snapshot() -> dict[str, float]:
    """Modification time of every watched file."""
    seen = {}
    for base in WATCH:
        paths = [base] if base.is_file() else base.rglob("*")
        for p in paths:
            if p.is_file() and p.name != ".DS_Store":
                seen[str(p)] = p.stat().st_mtime
    return seen


def build() -> None:
    """Rebuild into OUT; on success bump the version, on failure keep the old build."""
    staging = OUT.with_name(OUT.name + ".next")
    r = subprocess.run(
        [str(ROOT / "scripts" / "build-site.sh"), str(staging)],
        env=ENV,
        capture_output=True,
        text=True,
        check=False,  # a failed build is reported in the page, not raised
    )
    errors = "\n".join(line for line in r.stderr.splitlines() if "WARNING" not in line)
    with lock:
        if r.returncode == 0:
            if OUT.exists():
                subprocess.run(["rm", "-rf", str(OUT)], check=True)
            staging.rename(OUT)
            state["version"] += 1
            state["error"] = ""
            print(f"site-dev: rebuilt ({time.strftime('%H:%M:%S')})", flush=True)
        else:
            state["error"] = errors.strip() or f"build-site.sh exited {r.returncode}"
            print(
                f"site-dev: build failed, keeping the last good build:\n{state['error']}",
                file=sys.stderr,
                flush=True,
            )


def watch() -> None:
    last = snapshot()
    while True:
        time.sleep(0.3)
        now = snapshot()
        if now != last:
            last = now
            time.sleep(0.15)  # let an editor finish writing (save-via-rename)
            last = snapshot()
            build()


class Handler(http.server.SimpleHTTPRequestHandler):
    """Serves OUT, plus the reload script and its state endpoint."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(OUT), **kwargs)

    def log_message(self, *args):  # keep the terminal for build output
        pass

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _send(self, body: bytes, ctype: str, code: int = 200):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/__dev/state":
            with lock:
                return self._send(json.dumps(state).encode(), "application/json")
        if self.path == "/__dev/reload.js":
            return self._send(RELOAD_JS, "text/javascript")
        with lock:
            path = Path(self.translate_path(self.path))
            if path.is_dir():
                path = path / "index.html"
            if path.suffix == ".html" and path.is_file():
                html = path.read_bytes().replace(
                    b"</body>", b'<script src="/__dev/reload.js"></script></body>', 1
                )
                return self._send(html, "text/html; charset=utf-8")
            return super().do_GET()


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8899
    build()
    if not OUT.exists():
        print("site-dev: the first build failed; fix it and run again", file=sys.stderr)
        return 1
    threading.Thread(target=watch, daemon=True).start()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(
        f"site-dev: http://127.0.0.1:{port}  (saves under www/ reload the page; Ctrl-C to stop)",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
