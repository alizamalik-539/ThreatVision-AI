"""The static GitHub Pages demo and the export that produces it.

The demo publishes a database to the open internet and claims to run the real
console, so both claims are pinned here:

  PRIVACY -- docs/demo-data.json must contain nothing but seeded demo data.
    Every address in it has to appear in samples/*.pcap, none may be from the
    ranges a home/LAN capture is made of, and no account or key material may
    have come along. The export's own gate is exercised directly too: a
    database with a LAN address in it must be REFUSED, not warned about.

  NO DRIFT -- docs/demo-assets/console.{js,css} must be byte-identical to the
    files the real console serves. The demo reusing the shipped frontend is
    the entire point; a hand-edited copy would quietly become a fork.

  SELF-CONTAINED -- demo.html fetches only local files (no CDN, no backend),
    carries no template syntax or auth chrome, loads the shim before the
    console, and shows the honesty banner.

These run against the committed artifacts: no Docker, no network, no Groq.
"""
import ipaddress
import json
import os
import re
import sqlite3
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(REPO, "docs")
DEMO_HTML = os.path.join(DOCS, "demo.html")
DEMO_DATA = os.path.join(DOCS, "demo-data.json")
DEMO_ASSETS = os.path.join(DOCS, "demo-assets")

sys.path.insert(0, os.path.join(REPO, "scripts"))
import export_demo_data as exporter  # noqa: E402

import landing  # noqa: E402

pytestmark = pytest.mark.skipif(
    not os.path.isfile(DEMO_DATA),
    reason="demo not exported yet (python scripts/export_demo_data.py)")


@pytest.fixture(scope="module")
def data():
    with open(DEMO_DATA, encoding="utf-8") as fh:
        return json.load(fh)


@pytest.fixture(scope="module")
def demo_html():
    with open(DEMO_HTML, encoding="utf-8") as fh:
        return fh.read()


@pytest.fixture(scope="module")
def seed_addresses():
    """Every IP in the sample captures -- the only addresses allowed out."""
    return exporter.pcap_addresses()


def walk_strings(node):
    """Every string anywhere in the payload, keys included."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield k
            yield from walk_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk_strings(v)
    elif isinstance(node, str):
        yield node


IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def addresses_in(payload) -> set[str]:
    """Every IPv4 address appearing anywhere -- including inside LLM prose,
    which is where an unreviewed address would actually hide."""
    found = set()
    for s in walk_strings(payload):
        for cand in IP_RE.findall(s):
            try:
                ipaddress.ip_address(cand)
            except ValueError:
                continue
            found.add(cand)
    return found


# --- privacy ------------------------------------------------------------------

def test_no_lan_addresses_anywhere(data):
    """RFC1918 / loopback / link-local anywhere would mean real local capture.

    Scans the whole document, not just the detection rows: the triage and
    report text is LLM prose about the traffic and is published verbatim.
    """
    offenders = []
    for a in sorted(addresses_in(data)):
        ip = ipaddress.ip_address(a)
        if ip.is_private or ip.is_multicast or ip.is_reserved:
            offenders.append(a)
    assert offenders == [], f"LAN-shaped addresses in the published demo: {offenders}"


def test_every_address_came_from_the_seed_captures(data, seed_addresses):
    """The decisive check. An address the sample pcaps do not contain did not
    come from the demo seed, and has no business being published."""
    strays = sorted(addresses_in(data) - seed_addresses)
    assert strays == [], (
        f"addresses not present in samples/*.pcap: {strays}\n"
        f"Export only from a fresh seeded container.")


def test_no_account_or_key_material(data):
    blob = json.dumps(data)
    for needle in ("password", "password_hash", "csrf", "gsk_", "api_key",
                   "API_KEY", "Bearer ", "Authorization"):
        assert needle not in blob, f"demo-data.json leaks {needle!r}"
    assert '"username"' not in blob
    assert "users" not in data


def test_capture_window_is_a_replay_not_a_deployment(data):
    """Seconds of seeded replay, not days of someone's real traffic."""
    stamps = sorted(d["timestamp"] for d in data["detections"] if d.get("timestamp"))
    assert stamps, "no timestamps to check"
    import datetime as dt
    fmt = "%Y-%m-%d %H:%M:%S"
    lo = dt.datetime.strptime(str(stamps[0])[:19], fmt)
    hi = dt.datetime.strptime(str(stamps[-1])[:19], fmt)
    hours = (hi - lo).total_seconds() / 3600
    assert 0 <= hours <= exporter.MAX_SPAN_HOURS, f"span {hours:.2f}h"


def test_export_gate_refuses_a_database_with_lan_traffic(tmp_path):
    """The gate must ABORT, not warn. Builds a database that looks like real
    home capture and asserts the exporter refuses it."""
    db = tmp_path / "home.db"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE detections (id INTEGER PRIMARY KEY, src_ip TEXT,
            dst_ip TEXT, timestamp TEXT, fwd_packets INT, bwd_packets INT);
        CREATE TABLE telemetry (ip TEXT);
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);
    """)
    conn.executemany(
        "INSERT INTO detections (src_ip, dst_ip, timestamp, fwd_packets,"
        " bwd_packets) VALUES (?,?,?,?,?)",
        [("192.168.1.42", "93.184.216.34", "2026-08-05 14:10:08", 1, 1)] * 30)
    conn.commit()
    conn.row_factory = sqlite3.Row

    with pytest.raises(SystemExit) as e:
        exporter.verify_demo_only(conn, str(db))
    assert "REFUSING TO EXPORT" in str(e.value)


def test_export_gate_refuses_the_developers_own_database(tmp_path, monkeypatch):
    """Pointing the exporter at the local system_metrics.db must fail on
    identity alone, before any row is inspected."""
    fake_local = tmp_path / "system_metrics.db"
    conn = sqlite3.connect(fake_local)
    conn.executescript("""
        CREATE TABLE detections (id INTEGER PRIMARY KEY, src_ip TEXT,
            dst_ip TEXT, timestamp TEXT, fwd_packets INT, bwd_packets INT);
        CREATE TABLE telemetry (ip TEXT);
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);
    """)
    conn.commit()
    conn.row_factory = sqlite3.Row
    monkeypatch.setattr(exporter, "LOCAL_DB", str(fake_local))

    with pytest.raises(SystemExit) as e:
        exporter.verify_demo_only(conn, str(fake_local))
    assert "REFUSING TO EXPORT" in str(e.value)


# --- schema -------------------------------------------------------------------

def test_payload_has_every_section_the_shim_reads(data):
    for key in ("meta", "stats", "threat_map", "attack_coverage", "detections",
                "logs", "telemetry", "triage", "reports", "chat", "replay"):
        assert key in data, f"demo-data.json is missing {key!r}"
    for key in ("feed", "metrics", "pps_series"):
        assert key in data["replay"], f"replay is missing {key!r}"


def test_detections_carry_the_fields_the_console_renders(data):
    assert data["detections"], "no detections exported"
    for d in data["detections"]:
        for field in ("id", "src_ip", "cnn_verdict", "cnn_confidence",
                      "country", "timestamp"):
            assert field in d, f"detection {d.get('id')} missing {field!r}"
    suspicious = [d for d in data["detections"] if d["cnn_verdict"] == "suspicious"]
    assert suspicious, "a demo with no suspicious flows shows nothing"
    assert any(d.get("technique_id") for d in suspicious), \
        "no ATT&CK attribution survived the export"


def test_aggregations_match_the_detections(data):
    """The counters and the feed must describe the same run."""
    assert data["stats"]["detections"] == len(data["detections"])
    assert data["stats"]["suspicious"] == sum(
        1 for d in data["detections"] if d["cnn_verdict"] == "suspicious")
    assert data["threat_map"]["total_points"] == len(data["threat_map"]["points"])


def test_cached_triage_is_real_generated_output(data):
    assert data["triage"], "no cached triage -- the demo's triage action is dead"
    ids = {str(d["id"]) for d in data["detections"]}
    for det_id, t in data["triage"].items():
        assert det_id in ids, f"triage for unknown detection {det_id}"
        for field in ("severity", "summary", "recommended_actions", "evidence",
                      "model", "label"):
            assert field in t, f"triage {det_id} missing {field!r}"
        assert t["model"], f"triage {det_id} does not name the model that wrote it"


def test_every_promised_report_has_a_rendered_page(data):
    """`reports` drives the demo's report button; a listed id with no page
    would open a 404 in a new tab."""
    assert data["reports"], "no cached reports"
    for i in data["reports"]:
        page = os.path.join(DOCS, "demo-reports", f"{i}.html")
        assert os.path.isfile(page), f"report {i} promised but {page} missing"


def test_every_offered_action_has_content_behind_it(data):
    """The demo removes the triage/report button where nothing was cached, so
    the data must be able to answer every action it still offers: each id the
    shim would keep a button for must resolve to real content."""
    triage_ids = {int(i) for i in data["triage"]}
    report_ids = {int(i) for i in data["reports"]}
    det_ids = {d["id"] for d in data["detections"]}

    assert triage_ids <= det_ids, "cached triage for a detection not in the feed"
    assert report_ids <= det_ids, "cached report for a detection not in the feed"
    assert triage_ids or report_ids, "no actionable detections at all"
    for i in report_ids:
        assert os.path.isfile(os.path.join(DOCS, "demo-reports", f"{i}.html"))

    cov = data["meta"]["ai_coverage"]
    assert cov["with_cached_triage"] == len(triage_ids)
    assert cov["with_cached_report"] == len(report_ids)


def test_shim_gates_actions_and_leaves_the_console_alone(data):
    """The gating has to live in the shim: console.js is byte-compared against
    the shipped console, so the demo cannot fix this by editing it."""
    with open(os.path.join(DEMO_ASSETS, "demo-shim.js"), encoding="utf-8") as fh:
        shim = fh.read()
    assert "gateRowActions" in shim, "the dead-end gate is missing from the shim"
    assert "btn-report" in shim and "btn-triage" in shim

    with open(os.path.join(DEMO_ASSETS, "console.js"), encoding="utf-8") as fh:
        console_js = fh.read()
    assert "gateRowActions" not in console_js, \
        "gating leaked into the copied console -- it must stay verbatim"


def test_frozen_chat_answers_are_grounded(data):
    assert data["chat"], "no frozen chat answers"
    det_ids = {d["id"] for d in data["detections"]}
    for a in data["chat"]:
        assert a["question"] and a["response"]
        assert a["citations"], \
            f"frozen answer with no citations would misrepresent RAG: {a['question']}"
        for c in a["citations"]:
            assert c["id"] in det_ids, \
                f"citation #{c['id']} is not in the exported detections"


def test_replay_series_are_real_recorded_values(data):
    assert data["replay"]["feed"], "nothing to replay -- the demo would sit still"
    pps = data["replay"]["pps_series"]
    assert pps and all(isinstance(v, int) and v >= 0 for v in pps)
    assert sum(pps) == data["stats"]["packets_captured"], \
        "the rate series and the packet counter disagree"


def test_meta_states_the_demo_is_not_live(data):
    assert data["meta"]["live_llm_calls"] is False
    assert "pre-recorded" in data["meta"]["banner"]


# --- no drift from the real console -------------------------------------------

@pytest.mark.parametrize("copied,original", [
    ("console.js", "static/js/console.js"),
    ("console.css", "static/css/console.css"),
    ("chart.umd.min.js", "static/vendor/chart.umd.min.js"),
    ("world.geojson", "static/data/world.geojson"),
    # The shim and its stylesheet are sources too: editing docs/demo-assets/
    # directly would work locally and be silently lost on the next export.
    ("demo-shim.js", "scripts/demo_shim.js"),
    ("demo-extra.css", "scripts/demo_extra.css"),
])
def test_demo_runs_the_shipped_console_verbatim(copied, original):
    """Byte-identical or the demo has become a fork of the console."""
    with open(os.path.join(DEMO_ASSETS, copied), "rb") as fh:
        demo_bytes = fh.read()
    with open(os.path.join(REPO, original), "rb") as fh:
        real_bytes = fh.read()
    assert demo_bytes == real_bytes, (
        f"docs/demo-assets/{copied} differs from {original} -- re-run "
        f"scripts/export_demo_data.py instead of editing the copy")


# --- the demo page ------------------------------------------------------------

def test_demo_page_fetches_only_local_files(demo_html):
    """No CDN and no backend: every resource the page loads is in docs/."""
    resources = re.findall(r'<(?:script|link)\b[^>]*?(?:src|href)="([^"]+)"',
                           demo_html)
    external = [r for r in resources if r.startswith(("http://", "https://", "//"))]
    assert external == [], f"demo page loads external resources: {external}"
    for ref in resources:
        if ref.startswith("data:"):
            continue
        assert os.path.isfile(os.path.join(DOCS, ref)), f"{ref} is not in docs/"


def test_demo_page_has_no_template_syntax_or_auth_chrome(demo_html):
    assert not re.search(r"\{\{.*?\}\}|\{%.*?%\}", demo_html), \
        "unrendered Jinja survived into the static page"
    assert "chip-user" not in demo_html, "operator chip left in a session-less demo"
    assert "logout" not in demo_html, "sign-out form left in a session-less demo"


def test_demo_page_shows_the_honesty_banner(demo_html):
    assert "demo-banner" in demo_html
    for phrase in ("pre-recorded", "no live capture", "no live LLM calls"):
        assert phrase in demo_html, f"banner does not say {phrase!r}"


def test_shim_is_installed_before_the_console(demo_html):
    """console.js calls io() and fetch() as it loads; the stubs must already
    exist or the demo races its own data."""
    scripts = re.findall(r'<script[^>]*src="demo-assets/([^"]+)"', demo_html)
    assert "demo-shim.js" in scripts and "console.js" in scripts
    assert scripts.index("demo-shim.js") < scripts.index("console.js")
    assert "socket.io" not in demo_html, \
        "the real socket.io client would try to open a websocket"


def test_shim_holds_no_credentials():
    with open(os.path.join(DEMO_ASSETS, "demo-shim.js"), encoding="utf-8") as fh:
        shim = fh.read()
    for needle in ("gsk_", "api_key", "API_KEY", "Bearer ", "Authorization"):
        assert needle not in shim, f"shim contains {needle!r}"


def test_build_demo_html_runs_against_the_live_template(tmp_path, monkeypatch):
    """Exercise the generator itself, not just its committed output.

    Catches the failure that matters: someone edits templates/index.html and
    the rewrite silently stops matching, leaving Jinja or the auth chrome in a
    published page. Writes into a tmpdir so the real artifact is untouched.
    """
    monkeypatch.setattr(exporter, "DOCS", str(tmp_path))
    exporter.build_demo_html()

    out = tmp_path / "demo.html"
    assert out.is_file(), "build_demo_html() produced nothing"
    html = out.read_text(encoding="utf-8")
    assert not re.search(r"\{\{.*?\}\}|\{%.*?%\}", html), \
        "the template rewrite no longer matches templates/index.html"
    assert "demo-banner" in html
    assert "chip-user" not in html and "logout" not in html
    scripts = re.findall(r'<script[^>]*src="demo-assets/([^"]+)"', html)
    assert scripts.index("demo-shim.js") < scripts.index("console.js")


# --- the landing page links to it ---------------------------------------------

def test_landing_page_offers_the_demo_as_the_primary_cta():
    with open(os.path.join(DOCS, "index.html"), encoding="utf-8") as fh:
        html = fh.read()
    anchors = re.findall(r'<a\b[^>]*\bdata-demo-cta\b[^>]*>.*?</a>', html, re.S)
    assert len(anchors) >= 2, "expected the demo CTA in both the nav and the hero"
    for a in anchors:
        assert 'href="demo.html"' in a, f"demo CTA does not point at demo.html: {a}"
    hero = [a for a in anchors if "btn primary" in a]
    assert hero, "the demo is not the hero's PRIMARY button"
    # The GitHub link stays.
    assert "github.com/Zaidzyy/SecOps-AI" in html


def test_app_served_landing_absolutizes_the_demo_link():
    """Relative demo.html would 404 under Flask -- the demo is Pages-only."""
    landing.reset_cache()
    html = landing.render()
    for a in re.findall(r'<a\b[^>]*\bdata-demo-cta\b[^>]*>', html):
        m = re.search(r'href="([^"]+)"', a)
        assert m and m.group(1).startswith("https://"), \
            f"demo link not absolutized for the app: {a}"
        assert m.group(1).endswith("demo.html")
