"""The web UI as a file: a single offline HTML report, and the GitHub Pages copy in docs/."""

from __future__ import annotations

import json
from html import escape
from importlib import resources
from pathlib import Path

PAGES_CSP = ('<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; style-src \'self\' \'unsafe-inline\'; '
             'img-src \'self\' data:; connect-src \'self\'; base-uri \'none\'; form-action \'none\'">')


def asset(name: str) -> str:
    return (resources.files("flowmap") / "assets" / name).read_text(encoding="utf-8")


def _inline_json(rep: dict) -> str:
    # </script> inside a string would close the tag early
    return json.dumps(rep, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")


def html(rep: dict) -> str:
    """Everything in one file: the page, both scripts and the report. Opens offline."""
    scripts = (f"<script>window.FLOWMAP_REPORT = {_inline_json(rep)};</script>\n"
               f"<script>{asset('engine.js')}</script>\n<script>{asset('web.js')}</script>")
    page = asset("web.html").replace("<!--CSP-->", "").replace("<!--SCRIPTS-->", scripts)
    return page.replace("<title>flowmap</title>", f"<title>flowmap: {escape(rep['meta']['source'])}</title>")


def page(static: bool) -> str:
    scripts = '<script src="engine.js"></script>\n<script src="app.js"></script>'
    return asset("web.html").replace("<!--CSP-->", PAGES_CSP if static else "").replace("<!--SCRIPTS-->", scripts)


def export_site(rep: dict, out: Path) -> None:
    """docs/demo.json plus the page and scripts next to it, for GitHub Pages."""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    (out.parent / "index.html").write_text(page(static=True), encoding="utf-8")
    (out.parent / "app.js").write_text(asset("web.js"), encoding="utf-8")
    (out.parent / "engine.js").write_text(asset("engine.js"), encoding="utf-8")
    (out.parent / ".nojekyll").write_text("", encoding="utf-8")
