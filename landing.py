"""The public landing page, served from the same source as GitHub Pages.

docs/index.html is the Pages site root (Settings -> Pages -> main /docs), so it
has to stay a valid standalone static page: its asset URLs are plain relative
paths (`assets/globe.mp4`) that resolve next to index.html when Pages serves
it. The Flask app serves that *same file* rather than a copy -- one page, two
hosts, no drift -- by rewriting exactly two things on the way out:

  * `"assets/..."` -> `"/landing-assets/..."`, matching the route in app_groq
    that streams docs/assets straight off disk. The clips are ~2.5 MB; copying
    them into static/ just to avoid a rewrite is the worse trade.
  * the nav CTA marked `data-console-cta`, which reads "View on GitHub" on
    Pages (where there is no console to open) and becomes "Open console" ->
    /console when there is a live app behind it.

Nothing else is touched, and the rewrite is a pure function of the file, so
editing docs/index.html updates both surfaces at once.
"""
from __future__ import annotations

import os
import re

DOCS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs")
INDEX_PATH = os.path.join(DOCS_DIR, "index.html")
ASSETS_DIR = os.path.join(DOCS_DIR, "assets")

# Where the app serves docs/assets from. Absolute so it resolves the same from
# "/" and from any deeper URL a future route might render the landing at.
ASSET_URL_PREFIX = "/landing-assets/"
CONSOLE_PATH = "/console"
CONSOLE_CTA_LABEL = "Open console"

# Matches the attributes that can carry an asset path: src/poster on the
# <video> tags, content on the og:image meta.
_ASSET_REF_RE = re.compile(r'\b(?P<attr>src|href|poster|content)="assets/')
_CTA_RE = re.compile(r'<a\b([^>]*\bdata-console-cta\b[^>]*)>(.*?)</a>', re.S)
_HREF_RE = re.compile(r'\shref="[^"]*"')

# (mtime, rendered html). Editing docs/index.html invalidates it, so a dev
# server picks up changes without a restart.
_cache: tuple[float, str] | None = None


def _rewrite_assets(html: str) -> str:
    return _ASSET_REF_RE.sub(
        lambda m: f'{m.group("attr")}="{ASSET_URL_PREFIX}', html)


def _rewrite_cta(html: str) -> str:
    """Point the marked nav CTA at the console, keeping its other attributes."""
    def sub(m: re.Match) -> str:
        attrs = _HREF_RE.sub("", m.group(1))
        return f'<a{attrs} href="{CONSOLE_PATH}">{CONSOLE_CTA_LABEL}</a>'
    return _CTA_RE.sub(sub, html)


def render() -> str:
    """The landing page as the app should serve it."""
    global _cache
    mtime = os.path.getmtime(INDEX_PATH)
    if _cache is None or _cache[0] != mtime:
        with open(INDEX_PATH, encoding="utf-8") as fh:
            source = fh.read()
        _cache = (mtime, _rewrite_cta(_rewrite_assets(source)))
    return _cache[1]


def reset_cache() -> None:
    """Tests only: drop the memoized render."""
    global _cache
    _cache = None
