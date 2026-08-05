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
  * the links marked `data-demo-cta`, which point at the static demo. That
    demo (demo.html + ~1 MB of exported data and copied console assets) is a
    Pages artifact and is deliberately NOT shipped in the container image, so
    when the app serves this page the link is made absolute to the published
    site instead of 404-ing on a relative path that resolves nowhere.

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

# Where the published demo lives. Only used to absolutize the demo links when
# the app serves this page; on Pages they stay relative and never touch this.
PAGES_BASE = "https://zaidzyy.github.io/SecOps-AI/"

# Matches the attributes that can carry an asset path: src/poster on the
# <video> tags, content on the og:image meta.
_ASSET_REF_RE = re.compile(r'\b(?P<attr>src|href|poster|content)="assets/')
_CTA_RE = re.compile(r'<a\b([^>]*\bdata-console-cta\b[^>]*)>(.*?)</a>', re.S)
_DEMO_RE = re.compile(r'(<a\b[^>]*\bdata-demo-cta\b[^>]*\shref=")(?!https?:)([^"]*)(")')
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


def _rewrite_demo_links(html: str) -> str:
    """Absolutize the demo links against the published site.

    The demo is a Pages-only artifact, so a relative `demo.html` served from
    "/" would 404. Already-absolute hrefs are left alone.
    """
    return _DEMO_RE.sub(lambda m: m.group(1) + PAGES_BASE + m.group(2) + m.group(3),
                        html)


def render() -> str:
    """The landing page as the app should serve it."""
    global _cache
    mtime = os.path.getmtime(INDEX_PATH)
    if _cache is None or _cache[0] != mtime:
        with open(INDEX_PATH, encoding="utf-8") as fh:
            source = fh.read()
        _cache = (mtime,
                  _rewrite_demo_links(_rewrite_cta(_rewrite_assets(source))))
    return _cache[1]


def reset_cache() -> None:
    """Tests only: drop the memoized render."""
    global _cache
    _cache = None
