"""Write the demo's RECORDED pages as plain static files, for a host that cannot run Python (GitHub Pages).

    uv run python scripts/build_static_demo.py demo/gulyabani-demo.db site --base /gulyabani

The pages are the same ones `gulyabani.demo_app` serves: the landing page, the list of recorded cards, one page per
card, and the two static files. They are fetched from the app itself (in-process, on a temporary COPY of the demo
database, so the original file is never opened for writing) and saved as `index.html` files, so a plain file server
shows them. Nothing is scanned, uploaded or fetched, and the output holds no script except the project's own
`ui.js`, which only filters the table and opens or closes evidence blocks.

`--base` is the folder the site lives in on the host (a GitHub project site lives under `/<repository name>`).
Every link that starts with "/" gets that prefix. The security headers of the app cannot be sent by a static host,
so the same policy is written into each page as a `<meta http-equiv>` tag (the `frame-ancestors` part only works as
a header and is left out).

Known limits (also in docs/web-ui.md):
- This is a snapshot: re-run the script after the demo database changes.
- The host adds its own headers; the ones in the app (no-store, nosniff, no-referrer) are not sent.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

LINK = re.compile(r'(?P<attr>href|src)="(?P<url>/[^"]*)"')
DETAIL = re.compile(r"/ui/(?:extension|contract)/\d+")
STATIC_FILES = ("/ui/static/ui.css", "/ui/static/ui.js")


def _policy(header: str) -> str:
    """The Content-Security-Policy header without the directives a meta tag cannot carry."""
    parts = [p.strip() for p in header.split(";") if p.strip() and not p.strip().startswith("frame-ancestors")]
    return "; ".join(parts)


def _page(html: str, csp: str, base: str) -> str:
    meta = f'<meta http-equiv="Content-Security-Policy" content="{_policy(csp)}">'
    if "<head>" not in html:
        raise ValueError("a page has no <head> tag, so the policy cannot be added")
    html = html.replace("<head>", "<head>" + meta, 1)
    return LINK.sub(lambda m: f'{m.group("attr")}="{base}{m.group("url")}"', html)


def _target(out: Path, url: str) -> Path:
    if url.startswith("/ui/static/"):
        return out / url.lstrip("/")
    return out / url.lstrip("/") / "index.html"


def build(database: Path, out: Path, base: str = "") -> list[str]:
    """Write the site into `out` (which must not exist yet). Returns the URLs that were saved."""
    if out.exists():
        raise FileExistsError(f"{out} already exists; choose a new folder")
    base = base.rstrip("/")
    with tempfile.TemporaryDirectory(prefix="gulyabani-static-") as tmp:
        copy = Path(tmp) / "demo.db"
        shutil.copyfile(database, copy)
        previous = os.environ.get("DATABASE_PATH")
        os.environ["DATABASE_PATH"] = str(copy)
        try:
            from fastapi.testclient import TestClient

            from gulyabani.demo_app import app

            client = TestClient(app)
            saved: list[str] = []

            def save(url: str) -> str:
                response = client.get(url)
                if response.status_code != 200:
                    raise RuntimeError(f"{url} answered {response.status_code}")
                target = _target(out, url)
                target.parent.mkdir(parents=True, exist_ok=True)
                if url in STATIC_FILES:
                    target.write_bytes(response.content)
                else:
                    csp = response.headers["content-security-policy"]
                    target.write_text(_page(response.text, csp, base), encoding="utf-8", newline="\n")
                saved.append(url)
                return response.text

            save("/")
            listing = save("/ui")
            for url in sorted(set(DETAIL.findall(listing))):
                save(url)
            for url in STATIC_FILES:
                save(url)
            (out / ".nojekyll").write_text("", encoding="utf-8")
            return saved
        finally:
            if previous is None:
                os.environ.pop("DATABASE_PATH", None)
            else:
                os.environ["DATABASE_PATH"] = previous


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the recorded demo pages as static files.")
    parser.add_argument("database", type=Path, help="the demo database, for example demo/gulyabani-demo.db")
    parser.add_argument("out", type=Path, help="a new folder for the site")
    parser.add_argument("--base", default="", help="folder of the site on the host, for example /gulyabani")
    args = parser.parse_args(argv)
    try:
        saved = build(args.database, args.out, args.base)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Wrote {len(saved)} pages and files to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
