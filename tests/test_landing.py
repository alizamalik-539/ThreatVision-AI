"""The public landing page, on both surfaces it has to work on.

docs/index.html is served two ways -- statically by GitHub Pages (Settings ->
Pages -> main /docs) and rewritten by Flask at "/" -- and the two disagree
about exactly two things: where the assets live and what the nav CTA does.
What is pinned here:

  - "/" answers 200 to an anonymous client, and /console does not
  - every asset the page references actually serves from /landing-assets/, and
    no un-rewritten "assets/..." URL survives into the app-served HTML
  - the data-console-cta button says "Open console" -> /console when the app
    serves it, and still says "View on GitHub" in the file Pages serves
  - the Pages contract itself: relative asset paths resolve inside docs/, and
    .nojekyll is present so nothing gets stripped
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from conftest import connect, register_and_login  # noqa: E402

import app_groq  # noqa: E402  -- conftest points SECOPS_DB at a temp file first
import auth  # noqa: E402
import landing  # noqa: E402


@pytest.fixture
def client(migrated_db, monkeypatch):
    """Anonymous client -- the landing page must work without a session."""
    monkeypatch.setattr(app_groq, "get_db_connection", lambda: connect(migrated_db))
    app_groq.app.config.update(TESTING=True)
    auth.reset_login_limiter()
    landing.reset_cache()
    return app_groq.app.test_client()


@pytest.fixture
def source_html():
    with open(landing.INDEX_PATH, encoding="utf-8") as fh:
        return fh.read()


# --- the app surface ----------------------------------------------------------

def test_landing_page_serves_anonymously(client):
    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert "SECOPS-AI" in body
    assert "<video" in body, "landing page lost its video elements"


def test_console_is_still_gated(client):
    """Moving the console to /console must not have opened it."""
    resp = client.get("/console")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


def test_logged_in_user_gets_the_console(client):
    register_and_login(client)
    resp = client.get("/console")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "static/js/console.js" in html, "/console is not serving the console"


def test_every_referenced_asset_serves(client):
    """Walk the rendered page's asset URLs and fetch each one. Catches a
    renamed/dropped clip, which no amount of HTML inspection would."""
    html = client.get("/").get_data(as_text=True)
    refs = set(re.findall(r'"(/landing-assets/[^"]+)"', html))
    assert refs, "landing page references no assets -- the rewrite broke"
    for url in sorted(refs):
        assert client.get(url).status_code == 200, f"{url} not served"


def test_no_unrewritten_asset_urls_remain(client):
    """A leftover relative "assets/..." would 404 under the app (it resolves
    against "/" there, where nothing is mounted)."""
    html = client.get("/").get_data(as_text=True)
    leftovers = re.findall(r'(?:src|href|poster|content)="assets/[^"]*"', html)
    assert leftovers == [], f"un-rewritten asset URLs: {leftovers}"


def test_landing_assets_are_public(client):
    """Anonymous, since the page embedding them is anonymous."""
    assert client.get("/landing-assets/globe.mp4").status_code == 200


def test_landing_assets_refuse_traversal(client):
    """The route serves docs/assets and nothing above it."""
    resp = client.get("/landing-assets/../index.html")
    assert resp.status_code in (301, 308, 404), resp.status_code
    if resp.status_code in (301, 308):  # werkzeug normalizes the path first
        assert "/landing-assets/" not in resp.headers["Location"]


def test_cta_points_at_the_console_when_the_app_serves_it(client):
    html = client.get("/").get_data(as_text=True)
    m = re.search(r'<a\b[^>]*\bdata-console-cta\b[^>]*>(.*?)</a>', html, re.S)
    assert m, "the data-console-cta anchor is gone from the landing page"
    assert 'href="/console"' in m.group(0)
    assert "Open console" in m.group(1)
    assert "github.com" not in m.group(0)


# --- the GitHub Pages contract ------------------------------------------------

def test_cta_stays_a_github_link_in_the_published_file(source_html):
    """Pages serves docs/index.html untouched -- there is no console behind it,
    so the button must not offer one."""
    m = re.search(r'<a\b[^>]*\bdata-console-cta\b[^>]*>(.*?)</a>', source_html, re.S)
    assert m, "the data-console-cta anchor is gone from docs/index.html"
    assert "github.com" in m.group(0)
    assert "/console" not in m.group(0)


def test_source_asset_paths_resolve_inside_docs(source_html):
    """Every relative reference must exist relative to docs/, which is what
    Pages serves as the site root."""
    refs = re.findall(r'(?:src|href|poster|content)="([^"]+)"', source_html)
    relative = [r for r in refs
                if not r.startswith(("http://", "https://", "//", "#", "data:",
                                     "mailto:"))
                and "/" in r]
    assert relative, "no relative asset references found -- did the page change?"
    for ref in relative:
        path = os.path.join(landing.DOCS_DIR, ref.replace("/", os.sep))
        assert os.path.isfile(path), f"{ref} does not resolve inside docs/"


def test_nojekyll_is_present():
    """Without it Pages runs Jekyll, which strips paths beginning with _ and
    can drop files the page depends on."""
    assert os.path.isfile(os.path.join(landing.DOCS_DIR, ".nojekyll"))


# --- the renderer ------------------------------------------------------------

def test_render_is_cached_until_the_file_changes(tmp_path, monkeypatch):
    """The page is read off disk per request; memoizing on mtime keeps that
    from being a file read per visitor while still picking up edits."""
    landing.reset_cache()
    first = landing.render()
    assert landing.render() is first  # same object -> served from cache

    monkeypatch.setattr(landing.os.path, "getmtime", lambda _p: 1.0)
    assert landing.render() is not first
