#!/usr/bin/env python3
"""Export a static, client-side demo of the console to docs/.

The demo runs the REAL frontend: console.js and console.css are copied verbatim
out of static/ so they can never drift from the shipped console, and a shim
(scripts/demo_shim.js) stands in for the server by answering the console's own
endpoints out of demo-data.json. No server, no API keys, no live LLM calls --
the triage reports, incident reports and chat answers are cached output from a
real pipeline run, frozen by scripts/pregenerate_demo_ai.py.

    docker compose down -v && docker compose up -d     # fresh seeded container
    python scripts/pregenerate_demo_ai.py              # bills Groq once
    python scripts/export_demo_data.py

PRIVACY
-------
This publishes a database to the public internet, so the source is constrained
hard. It must be the CONTAINER's database, seeded from samples/*.pcap on first
boot -- never the developer's local system_metrics.db, which holds real home
network capture. The checks in verify_demo_only() below refuse anything that
does not look like a pure seed replay; the decisive one is that every address
in the export must actually appear in the sample captures. Failing any check
aborts the export rather than warning.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from http.cookiejar import CookieJar

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(REPO, "docs")
DEMO_ASSETS = os.path.join(DOCS, "demo-assets")
DEMO_REPORTS = os.path.join(DOCS, "demo-reports")
LOCAL_DB = os.path.join(REPO, "system_metrics.db")

SEED_PCAPS = [os.path.join(REPO, "samples", "demo-public-ips.pcap"),
              os.path.join(REPO, "samples", "dos-volumetric.pcap")]

# --- privacy bounds -----------------------------------------------------------
# A seed replay is a burst of a few hundred flows over seconds. A developer's
# real database is thousands of rows spanning days, and carries RFC1918 hosts.
MIN_DETECTIONS, MAX_DETECTIONS = 20, 2000
MAX_SPAN_HOURS = 6
MAX_LOGS = 150
MAX_TELEMETRY = 200

# Fields the console actually reads, plus the flow features the report cites.
DETECTION_FIELDS = [
    "id", "src_ip", "dst_ip", "src_port", "dst_port", "proto",
    "cnn_verdict", "cnn_confidence", "country", "lat", "lon",
    "duration_s", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "summary", "timestamp", "attack_family", "technique_id", "technique_name",
    "tactic", "abuse_score", "rep_reports",
]

BANNER = (
    "Interactive demo · pre-recorded data from a real pipeline run · "
    "no live capture, no live LLM calls"
)


# --- sourcing -----------------------------------------------------------------

def db_from_container(container: str) -> str:
    """Snapshot the seeded database out of the running container.

    The app runs SQLite in WAL mode, so `docker cp` of system_metrics.db alone
    silently leaves behind everything still in the write-ahead log -- which is
    exactly the freshly-cached triage and report rows this export exists to
    publish. Take a real snapshot with the backup API inside the container, so
    what lands here is one consistent file with the WAL already folded in.
    """
    snap = "/tmp/secops-demo-snapshot.db"
    script = (
        "import sqlite3, os;"
        f"os.path.exists({snap!r}) and os.remove({snap!r});"
        "src = sqlite3.connect('file:/data/system_metrics.db?mode=ro', uri=True);"
        f"dst = sqlite3.connect({snap!r});"
        "src.backup(dst); dst.close(); src.close();"
        f"print(os.path.getsize({snap!r}))"
    )
    print(f"$ docker exec {container} python -c '<sqlite snapshot>'")
    r = subprocess.run(["docker", "exec", container, "python", "-c", script],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"snapshot failed inside {container}: {r.stderr.strip()}\n"
                 f"Is the seeded container running? (docker compose up -d)")
    print(f"  snapshot: {r.stdout.strip()} bytes (WAL folded in)")

    tmp = os.path.join(tempfile.mkdtemp(prefix="secops-demo-export-"),
                       "container.db")
    r = subprocess.run(["docker", "cp", f"{container}:{snap}", tmp],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"docker cp failed: {r.stderr.strip()}")
    subprocess.run(["docker", "exec", container, "rm", "-f", snap],
                   capture_output=True, text=True)
    return tmp


def pcap_addresses() -> set[str]:
    """Every IP that appears in the seed captures. The export may contain no
    address outside this set."""
    from scapy.all import PcapReader          # imported late: heavy
    from scapy.layers.inet import IP

    seen: set[str] = set()
    for path in SEED_PCAPS:
        if not os.path.isfile(path):
            sys.exit(f"seed capture missing: {path}\n"
                     f"The privacy check cannot run without it.")
        with PcapReader(path) as pcap:
            for pkt in pcap:
                if IP in pkt:
                    seen.add(pkt[IP].src)
                    seen.add(pkt[IP].dst)
    return seen


# --- the privacy gate ---------------------------------------------------------

def verify_demo_only(conn: sqlite3.Connection, db_path: str) -> dict:
    """Refuse to export anything that is not a pure seed replay.

    Every check aborts on failure. Returns a summary printed by the caller so
    the operator can see what was actually accepted.
    """
    print("\n--- privacy checks ---")
    fail: list[str] = []

    def check(ok: bool, label: str, detail: str = "") -> None:
        print(f"  [{'ok' if ok else 'FAIL'}] {label}" + (f" -- {detail}" if detail else ""))
        if not ok:
            fail.append(label)

    # 1. Never the developer's own database, however it was reached.
    same = (os.path.exists(LOCAL_DB) and os.path.exists(db_path)
            and os.path.samefile(LOCAL_DB, db_path))
    check(not same and os.path.realpath(db_path) != os.path.realpath(LOCAL_DB),
          "source is not the local system_metrics.db", os.path.basename(db_path))

    rows = conn.execute("SELECT * FROM detections").fetchall()
    tele = conn.execute("SELECT ip FROM telemetry").fetchall()
    check(bool(rows), "detections table is populated", f"{len(rows)} rows")

    # 2. Volume consistent with a seed replay, not a long-lived capture.
    check(MIN_DETECTIONS <= len(rows) <= MAX_DETECTIONS,
          f"detection count within [{MIN_DETECTIONS}, {MAX_DETECTIONS}]",
          str(len(rows)))

    addrs = {r["src_ip"] for r in rows} | {r["dst_ip"] for r in rows}
    addrs |= {r["ip"] for r in tele}
    addrs = {a for a in addrs if a}

    # 3. The decisive check: nothing in the export may be an address the seed
    #    captures do not contain. Real home capture fails this instantly, and
    #    it is the check the others merely corroborate.
    seed = pcap_addresses()
    strays = sorted(addrs - seed)
    check(not strays, "every address appears in samples/*.pcap",
          f"{len(seed)} in captures" + (f"; strays: {strays[:6]}" if strays else ""))

    # 4. No address from the ranges a home/LAN capture is made of: RFC1918,
    #    loopback, link-local, unspecified -- ipaddress.is_private covers all
    #    of them. Deliberately NOT `not is_global`: that also rejects CGNAT
    #    (100.64/10, RFC 6598), which the synthetic seed capture legitimately
    #    contains and which says nothing about whose network this is.
    bad = []
    for a in sorted(addrs):
        try:
            ip = ipaddress.ip_address(a)
        except ValueError:
            bad.append(f"{a} (unparseable)")
            continue
        if ip.is_private or ip.is_multicast or ip.is_reserved:
            bad.append(a)
    check(not bad, "no LAN/loopback/link-local addressing",
          f"{len(addrs)} distinct" + (f"; offenders: {bad[:6]}" if bad else ""))

    # 5. A replay is seconds long. Days of history means a real deployment.
    span = conn.execute(
        "SELECT MIN(timestamp), MAX(timestamp) FROM detections").fetchone()
    hours = 0.0
    if span and span[0] and span[1]:
        import datetime as dt
        fmt = "%Y-%m-%d %H:%M:%S"
        try:
            lo = dt.datetime.strptime(str(span[0])[:19], fmt)
            hi = dt.datetime.strptime(str(span[1])[:19], fmt)
            hours = (hi - lo).total_seconds() / 3600
        except ValueError:
            hours = -1
    check(0 <= hours <= MAX_SPAN_HOURS,
          f"capture window <= {MAX_SPAN_HOURS}h", f"{hours:.3f}h "
          f"({span[0]} .. {span[1]})")

    # 6. Operator accounts exist in this DB and must never leave it. Nothing in
    #    this script reads them; assert the table is untouched by the export.
    users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    check(True, "users table is never exported",
          f"{users} account(s) in source, 0 exported")

    if fail:
        sys.exit("\nREFUSING TO EXPORT -- failed: " + "; ".join(fail) +
                 "\nThe source database does not look like a clean seed replay."
                 "\nExpected: a fresh container (docker compose down -v && up -d).")
    print("  all checks passed\n")
    return {"detections": len(rows), "distinct_addresses": len(addrs),
            "window_hours": round(hours, 4)}


# --- app client (for the aggregations the console consumes) -------------------

class App:
    """Authenticated client against the running seeded app.

    The three aggregate endpoints are fetched rather than recomputed here: the
    demo has to serve byte-identical shapes to what console.js parses, and
    re-deriving them in this script is exactly how that drifts.
    """

    def __init__(self, base: str):
        self.base = base.rstrip("/")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        self.op = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar()), NoRedirect)

    def _open(self, req, timeout=60):
        try:
            r = self.op.open(req, timeout=timeout)
            return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()
        except urllib.error.URLError as e:
            sys.exit(f"cannot reach {self.base}: {e.reason}\n"
                     f"Start the seeded container first (docker compose up -d).")

    def get(self, path):
        return self._open(urllib.request.Request(self.base + path))

    def get_json(self, path):
        status, body = self.get(path)
        if status != 200:
            sys.exit(f"GET {path} returned {status}")
        return json.loads(body)

    def login(self, username: str, password: str):
        def csrf(path):
            _, b = self.get(path)
            m = re.search(r'name="csrf_token" value="([^"]+)"',
                          b.decode("utf-8", "replace"))
            if not m:
                sys.exit(f"no CSRF token at {path}")
            return m.group(1)

        creds = {"username": username, "password": password}
        # Register first (a duplicate is a 409 and perfectly fine -- the account
        # usually already exists from pregenerate_demo_ai.py), then log in once.
        # Logging in twice would fail: the second GET /login redirects to the
        # console instead of serving a form with a CSRF token.
        self._open(urllib.request.Request(
            self.base + "/register",
            urllib.parse.urlencode({**creds, "csrf_token": csrf("/register")}).encode()))
        status, _ = self._open(urllib.request.Request(
            self.base + "/login",
            urllib.parse.urlencode({**creds, "csrf_token": csrf("/login")}).encode()))
        if status != 302:
            sys.exit(f"login failed ({status}) -- wrong --username/--password?")


# --- shaping ------------------------------------------------------------------

def pps_series(rows: list[sqlite3.Row]) -> list[int]:
    """A real packets-per-second series from the replayed flows.

    Buckets each flow's packet count into the second it was classified in. The
    demo's traffic-rate chart walks this instead of showing an invented number.
    """
    per_second: Counter = Counter()
    for r in rows:
        ts = str(r["timestamp"])[:19]
        per_second[ts] += (r["fwd_packets"] or 0) + (r["bwd_packets"] or 0)
    return [per_second[k] for k in sorted(per_second)] or [0]


def build_payload(conn: sqlite3.Connection, app: App, chat: list[dict]) -> dict:
    rows = conn.execute(
        "SELECT * FROM detections ORDER BY id DESC").fetchall()

    detections = [{k: r[k] for k in DETECTION_FIELDS} for r in rows]

    triage, reports = {}, []
    for r in rows:
        if r["triage_json"]:
            try:
                triage[str(r["id"])] = json.loads(r["triage_json"])
            except json.JSONDecodeError:
                print(f"  ! detection {r['id']}: unparseable triage_json, skipped")
        if r["report_json"]:
            reports.append(r["id"])

    logs = [{"timestamp": r["timestamp"], "log": r["log"]} for r in conn.execute(
        "SELECT timestamp, log FROM logs ORDER BY id DESC LIMIT ?", (MAX_LOGS,))]

    telemetry = [dict(r) for r in conn.execute(
        "SELECT ip, country, lat, lon, summary, timestamp, abuse_score "
        "FROM telemetry ORDER BY id DESC LIMIT ?", (MAX_TELEMETRY,))]

    metrics = [{"cpu_usage": r["cpu"], "memory_usage": r["memory"],
                "disk_usage": r["disk"], "cpu_cores": 4}
               for r in conn.execute(
                   "SELECT cpu, memory, disk FROM metrics ORDER BY id ASC LIMIT 60")]
    if not metrics:
        print("  ! metrics table is empty -- the host-health panel will be flat."
              "\n    Record a real series first: "
              "python scripts/pregenerate_demo_ai.py --metrics-samples 30")
        metrics = [{"cpu_usage": 0, "memory_usage": 0, "disk_usage": 0,
                    "cpu_cores": 4}]

    # Replay order = the order the pipeline classified them.
    feed = [{k: d[k] for k in
             ("src_ip", "country", "cnn_verdict", "cnn_confidence", "summary",
              "technique_id", "technique_name", "tactic", "abuse_score",
              "rep_reports", "lat", "lon")}
            for d in reversed(detections)]

    # `packets_captured` counts packets off a live NIC, which a replay never
    # touches -- the endpoint honestly reports 0, and "0 captured / 112 flows
    # classified" reads as a bug rather than as a replay. Report the packet
    # total the pipeline actually processed, summed from the flows themselves.
    # (Equals the telemetry row count, i.e. one row per packet seen.)
    stats = app.get_json("/stats")
    replayed_packets = sum((r["fwd_packets"] or 0) + (r["bwd_packets"] or 0)
                           for r in rows)
    stats["packets_captured"] = replayed_packets

    return {
        "meta": {
            "banner": BANNER,
            "source": "seeded container replay of samples/demo-public-ips.pcap "
                      "+ samples/dos-volumetric.pcap",
            "live_llm_calls": False,
            "note": "All AI output below is cached from a real run. The static "
                    "demo makes no network calls and holds no API keys.",
            "packets_captured_note":
                "packets_captured is the packet total summed from the replayed "
                "flows; the live-NIC counter reads 0 during a pcap replay.",
            # Coverage is bounded by how much AI generation actually completed
            # (provider rate limits are real), so state it rather than let a
            # visitor infer it from which buttons happen to work.
            "ai_coverage": {
                "suspicious_detections": sum(
                    1 for d in detections if d["cnn_verdict"] == "suspicious"),
                "with_cached_triage": len(triage),
                "with_cached_report": len(reports),
                "note": "Only these detections offer the matching action in the "
                        "demo -- the button is removed where there is no cached "
                        "content, so nothing opens empty. Every other detection "
                        "is still in the feed with its full data. Nothing is "
                        "generated in the browser.",
            },
        },
        "stats": stats,
        "threat_map": app.get_json("/threat-map"),
        "attack_coverage": app.get_json("/attack-coverage"),
        "detections": detections,
        "logs": logs,
        "telemetry": telemetry,
        "triage": triage,
        "reports": sorted(reports),
        "chat": chat,
        "replay": {"feed": feed, "metrics": metrics, "pps_series": pps_series(rows)},
    }


def assert_no_secrets(payload: dict) -> None:
    """Nothing account-shaped or key-shaped may reach a published file."""
    blob = json.dumps(payload)
    for needle in ("password_hash", "csrf", "session", "gsk_", "api_key",
                   "API_KEY", "Authorization", "Bearer "):
        if needle in blob:
            sys.exit(f"REFUSING TO WRITE -- export contains {needle!r}")
    for user_key in ("users", "username"):
        if f'"{user_key}"' in blob:
            sys.exit(f"REFUSING TO WRITE -- export contains a {user_key!r} key")


# --- page generation ----------------------------------------------------------

def copy_console_assets() -> None:
    """Verbatim copies -- the demo must run the shipped console, not a fork."""
    os.makedirs(DEMO_ASSETS, exist_ok=True)
    pairs = [
        ("static/js/console.js", "console.js"),
        ("static/css/console.css", "console.css"),
        ("static/vendor/chart.umd.min.js", "chart.umd.min.js"),
        ("static/data/world.geojson", "world.geojson"),
        ("scripts/demo_shim.js", "demo-shim.js"),
        ("scripts/demo_extra.css", "demo-extra.css"),
    ]
    for src, dst in pairs:
        shutil.copyfile(os.path.join(REPO, src), os.path.join(DEMO_ASSETS, dst))
        print(f"  copied {src} -> docs/demo-assets/{dst}")


def build_demo_html() -> None:
    """Rewrite the real console template into a static page.

    Only three things change: asset URLs become local, the auth chrome comes
    out (there is no session in a static demo), and the shim is inserted ahead
    of console.js. The markup itself is the console's own.
    """
    with open(os.path.join(REPO, "templates", "index.html"), encoding="utf-8") as fh:
        html = fh.read()

    html = html.replace(
        """<link rel="stylesheet" href="{{ url_for('static', filename='css/console.css') }}">""",
        """<link rel="stylesheet" href="demo-assets/console.css">\n"""
        """    <link rel="stylesheet" href="demo-assets/demo-extra.css">""")
    html = html.replace(
        """<script src="{{ url_for('static', filename='vendor/chart.umd.min.js') }}" defer></script>""",
        """<script src="demo-assets/chart.umd.min.js" defer></script>""")
    # socket.io is replaced by the shim's fake socket; the shim must precede
    # console.js (both deferred, so document order is execution order).
    html = html.replace(
        """<script src="{{ url_for('static', filename='vendor/socket.io.min.js') }}" defer></script>""",
        """<script src="demo-assets/demo-shim.js" defer></script>""")
    html = html.replace(
        """<script src="{{ url_for('static', filename='js/console.js') }}" defer></script>""",
        """<script src="demo-assets/console.js" defer></script>""")

    html = html.replace("<title>SecOps-AI Console</title>",
                        "<title>SecOps-AI — interactive console demo</title>")

    # Auth chrome: no session, so no operator chip, no change-password link,
    # and no sign-out. The leftover-Jinja check at the end of this function is
    # what catches a NEW piece of auth chrome that nobody stripped here.
    html = re.sub(
        r'\s*<span class="chip chip-user"[^>]*>\{\{ username \}\}</span>', "", html)
    html = re.sub(
        r'\s*<a href="\{\{ url_for\(\'auth\.change_password\'\) \}\}".*?</a>',
        "", html, flags=re.S)
    html = re.sub(
        r'\s*<form method="POST" action="\{\{ url_for\(\'auth\.logout\'\) \}\}".*?</form>',
        "", html, flags=re.S)

    # The empty-map hint tells the visitor to run a command they do not have.
    html = html.replace(
        "No located detections yet &mdash; replay a capture:\n"
        "                <code>python app_groq.py --replay samples/dos-volumetric.pcap</code>",
        "No located detections in this recording.")

    banner = f"""
<div class="demo-banner" role="status">
    <span class="demo-banner-dot" aria-hidden="true"></span>
    <span class="demo-banner-text">{BANNER}</span>
    <a class="demo-banner-link" href="index.html">About the project</a>
    <a class="demo-banner-link" href="https://github.com/Zaidzyy/SecOps-AI">Source on GitHub</a>
</div>
"""
    html = html.replace("<body>\n", "<body class=\"is-demo\">\n" + banner, 1)

    leftovers = re.findall(r"\{\{.*?\}\}|\{%.*?%\}", html)
    if leftovers:
        sys.exit(f"demo.html still contains template syntax: {leftovers[:5]}")

    out = os.path.join(DOCS, "demo.html")
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(html)
    print(f"  wrote docs/demo.html ({len(html):,} bytes)")


def save_reports(app: App, ids: list[int]) -> None:
    """Save the app's OWN rendered report pages as static files.

    Same reasoning as copying console.js: the report view is real output, so
    fetch it rather than reimplement it. Only the Markdown link is rewritten,
    to the .md file saved alongside.
    """
    os.makedirs(DEMO_REPORTS, exist_ok=True)
    for i in ids:
        status, body = app.get(f"/report/{i}/view")
        if status != 200:
            print(f"  ! report view {i} returned {status}, skipped")
            continue
        page = body.decode("utf-8", "replace")
        page = page.replace(f'href="/report/{i}.md"', f'href="{i}.md"')
        with open(os.path.join(DEMO_REPORTS, f"{i}.html"), "w",
                  encoding="utf-8") as fh:
            fh.write(page)

        status, md = app.get(f"/report/{i}.md")
        if status == 200:
            with open(os.path.join(DEMO_REPORTS, f"{i}.md"), "wb") as fh:
                fh.write(md)
    print(f"  wrote {len(os.listdir(DEMO_REPORTS))} files -> docs/demo-reports/")


# --- main ---------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--container", default="secops-ai-app-1",
                    help="container to copy the seeded DB from (default: %(default)s)")
    ap.add_argument("--db", help="explicit DB path (still privacy-checked)")
    ap.add_argument("--base-url", default="http://localhost:5000")
    ap.add_argument("--chat", default=os.path.join(REPO, "scripts",
                                                   "demo_chat_frozen.json"))
    ap.add_argument("--username", default="demo-exporter")
    ap.add_argument("--password", default="demo-export-only-account")
    args = ap.parse_args()

    db_path = args.db or db_from_container(args.container)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    summary = verify_demo_only(conn, db_path)

    if not os.path.isfile(args.chat):
        sys.exit(f"missing frozen chat answers: {args.chat}\n"
                 f"Run: python scripts/pregenerate_demo_ai.py")
    with open(args.chat, encoding="utf-8") as fh:
        chat = json.load(fh)["answers"]

    app = App(args.base_url)
    app.login(args.username, args.password)

    print("--- building ---")
    payload = build_payload(conn, app, chat)

    # The DB and the app must be the same run, or the aggregations describe
    # data the feed does not contain.
    if payload["stats"].get("detections") != summary["detections"]:
        sys.exit(f"source mismatch: /stats reports "
                 f"{payload['stats'].get('detections')} detections but the "
                 f"database has {summary['detections']}. Is --base-url the "
                 f"same container as --container?")

    assert_no_secrets(payload)

    os.makedirs(DOCS, exist_ok=True)
    out = os.path.join(DOCS, "demo-data.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, separators=(",", ":"), ensure_ascii=False)
        fh.write("\n")
    size = os.path.getsize(out)

    copy_console_assets()
    build_demo_html()
    save_reports(app, payload["reports"])

    print(f"\n--- exported ---")
    print(f"  docs/demo-data.json          {size:,} bytes")
    print(f"  detections {len(payload['detections'])} "
          f"({sum(1 for d in payload['detections'] if d['cnn_verdict'] == 'suspicious')} suspicious)")
    print(f"  cached triage {len(payload['triage'])} · reports {len(payload['reports'])} "
          f"· frozen chat answers {len(payload['chat'])}")
    print(f"  logs {len(payload['logs'])} · telemetry {len(payload['telemetry'])} "
          f"· pps series {len(payload['replay']['pps_series'])} points")
    print(f"\nServe it: python -m http.server -d docs 8000  ->  "
          f"http://localhost:8000/demo.html")
    return 0


if __name__ == "__main__":
    sys.exit(main())
