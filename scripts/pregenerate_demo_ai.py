#!/usr/bin/env python3
"""Pre-generate the AI content the static demo freezes.

The GitHub Pages demo makes no live LLM calls -- there is no server and no API
key in the browser. Everything the demo shows under "triage", "report", and the
operator chat is real output from a real run, generated ONCE by this script
against a running app and then frozen.

Triage and report land in the app's own cache (the `triage_json` / `report_json`
columns on `detections`), so `export_demo_data.py` picks them up straight from
the database. Chat has no such cache -- it is a per-question synthesis -- so the
replies and their real citations are written to a JSON sidecar that the export
folds in.

Run this against the SEEDED CONTAINER, never a bare-metal instance carrying real
capture (see the privacy rules in export_demo_data.py):

    docker compose up -d
    python scripts/pregenerate_demo_ai.py
    python scripts/export_demo_data.py

Costs real Groq tokens: roughly (2 x len(ids)) + len(QUESTIONS) completions.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_OUT = os.path.join(REPO, "scripts", "demo_chat_frozen.json")

# One operator account used only to drive this script. It lives in the seeded
# container's DB and is never exported (export_demo_data.py refuses to read the
# users table at all).
ACCOUNT = {"username": "demo-exporter", "password": "demo-export-only-account"}

# Suspicious detections to pre-triage, chosen across all three attributed
# techniques so the demo's feed has depth wherever a visitor clicks. Resolved
# against the live DB at run time -- an id that is missing or not suspicious is
# skipped with a warning rather than silently producing a broken demo.
DEFAULT_IDS = [105, 78,            # T1046 Network Service Discovery
               89, 59,             # T1498 Network Denial of Service
               103, 72]            # T1499 Endpoint Denial of Service

# Questions worth freezing. Retrieval here is BM25 -- LEXICAL, not semantic --
# so a question phrased in abstractions the corpus never uses ("what are the
# most common attack techniques?") legitimately retrieves nothing and the chat
# says so. These are phrased the way the feature is actually good: literal
# tokens that exist in the incident rows (IPs, T-numbers, technique names,
# countries). Every entry is a real completion; keep the list short.
QUESTIONS = [
    "What did 193.0.4.146 do, and should I be worried about it?",
    "Show me the T1046 Network Service Discovery detections.",
    "Tell me about the Endpoint Denial of Service flows.",
    "What happened with 60.216.85.80?",
    "Which detections came from Brazil?",
]

# Groq rate-limits hard (HTTP 429 surfaces as a 503 from our endpoints, which
# degrade cleanly rather than crashing). Pace the calls and back off instead of
# writing a half-empty demo.
PACE_S = 6.0
MAX_ATTEMPTS = 4
BACKOFF_S = 45.0

# The chat's honest answer when BM25 retrieves nothing. A real response, but a
# useless thing to freeze into a demo -- it would read as a broken feature.
EMPTY_RETRIEVAL = "no matching incidents"


class Client:
    """Cookie-jar HTTP client that does not follow redirects."""

    def __init__(self, base: str):
        self.base = base.rstrip("/")

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None

        self.op = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar()), NoRedirect)

    def _open(self, req, timeout):
        try:
            r = self.op.open(req, timeout=timeout)
            return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def get(self, path, timeout=30):
        return self._open(urllib.request.Request(self.base + path), timeout)

    def post_form(self, path, data, timeout=30):
        req = urllib.request.Request(
            self.base + path, urllib.parse.urlencode(data).encode())
        return self._open(req, timeout)

    def post_json(self, path, payload=None, timeout=180):
        body = json.dumps(payload).encode() if payload is not None else b""
        req = urllib.request.Request(
            self.base + path, body, {"Content-Type": "application/json"})
        return self._open(req, timeout)

    def csrf(self, path):
        _, body = self.get(path)
        m = re.search(r'name="csrf_token" value="([^"]+)"',
                      body.decode("utf-8", "replace"))
        if not m:
            sys.exit(f"no CSRF token on {path} -- is the app running at {self.base}?")
        return m.group(1)

    def login(self):
        self.post_form("/register", {**ACCOUNT, "csrf_token": self.csrf("/register")})
        status, _ = self.post_form(
            "/login", {**ACCOUNT, "csrf_token": self.csrf("/login")})
        if status != 302:
            sys.exit(f"login failed ({status}) -- cannot drive the AI endpoints")


def suspicious_ids(client: Client, wanted: list[int]) -> list[int]:
    """Keep only ids that exist and are actually suspicious (the AI actions are
    offered on suspicious rows only)."""
    status, body = client.get("/detections?page=1&page_size=500")
    if status != 200:
        sys.exit(f"/detections returned {status}")
    rows = {r["id"]: r for r in json.loads(body)["items"]}
    keep = []
    for i in wanted:
        row = rows.get(i)
        if row is None:
            print(f"  ! detection {i} not in this database -- skipping")
        elif row.get("cnn_verdict") != "suspicious":
            print(f"  ! detection {i} is not suspicious -- skipping")
        else:
            keep.append(i)
    if not keep:
        sys.exit("none of the requested detections are usable -- is the DB seeded?")
    return keep


def _call(client: Client, path: str, payload=None, label: str = "") -> dict | None:
    """POST with backoff on the provider's rate limit. Returns the decoded body
    on success, None once the attempts are spent."""
    for attempt in range(1, MAX_ATTEMPTS + 1):
        t0 = time.monotonic()
        status, body = client.post_json(path, payload)
        took = time.monotonic() - t0
        try:
            data = json.loads(body)
        except Exception:
            data = {"error": body[:200].decode("utf-8", "replace")}
        if status == 200:
            print(f"  {label}: ok in {took:5.1f}s"
                  f"{' (already cached)' if data.get('cached') else ''}")
            return data
        reason = f"{data.get('error', status)} {data.get('reason', '')}".strip()
        rate_limited = "429" in reason or "rate" in reason.lower()
        if rate_limited and attempt < MAX_ATTEMPTS:
            wait = BACKOFF_S * attempt
            print(f"  {label}: rate limited, waiting {wait:.0f}s "
                  f"(attempt {attempt}/{MAX_ATTEMPTS})")
            time.sleep(wait)
            continue
        print(f"  ! {label} failed ({status}): {reason}")
        return None
    return None


def generate(client: Client, ids: list[int], kinds: tuple[str, ...] = ("triage", "report")) -> int:
    """Warm the app's own triage/report caches for `ids`. Returns the failures.

    `kinds` exists because the two cost wildly different amounts of quota: a
    report is one completion, while a triage is a bounded tool loop (up to five
    tool calls, then a forced synthesis). When the provider is rationing, doing
    the cheap pass first gets far more of the demo working per token spent.
    """
    failed = 0
    paths = {"triage": "/triage/{}", "report": "/report/{}"}
    for kind in kinds:
        path = paths[kind]
        for i in ids:
            if _call(client, path.format(i), label=f"{kind} {i}") is None:
                failed += 1
            time.sleep(PACE_S)
    return failed


def ask(client: Client, questions: list[str]) -> list[dict]:
    """Run each question through the real /chat endpoint and freeze the reply.

    An answer that retrieved nothing is REFUSED rather than frozen: it is a
    truthful response to a badly-matched question, but shipping it as the
    demo's answer would misrepresent a working feature as a broken one.
    """
    frozen = []
    for q in questions:
        data = _call(client, "/chat", {"message": q}, label=f"chat {q[:44]!r}")
        time.sleep(PACE_S)
        if data is None:
            continue
        answer = (data.get("response") or data.get("message") or "").strip()
        citations = data.get("citations") or []
        if not answer:
            print(f"  ! empty answer, not freezing: {q}")
            continue
        if EMPTY_RETRIEVAL in answer.lower() or not citations:
            print(f"  ! retrieved nothing ({len(citations)} citations), "
                  f"not freezing: {q}")
            continue
        frozen.append({"question": q, "response": answer, "citations": citations})
        print(f"     -> {len(citations)} citations")
    return frozen


def record_metrics(client: Client, samples: int) -> None:
    """Record a real host-health series from the running container.

    The `metrics` table is only written when /server-status is polled, which
    nothing does unless a console is open -- so a freshly seeded container has
    none, and the demo's host-health panel would be a flat zero line. Polling
    it here records genuine CPU/memory/disk from the same container the rest of
    the demo comes from. Each call samples CPU for a second, so this is slow by
    design, not by accident.
    """
    ok = 0
    for i in range(samples):
        status, _ = client.get("/server-status", timeout=30)
        if status == 200:
            ok += 1
        if (i + 1) % 10 == 0:
            print(f"  {ok}/{i + 1} samples recorded")
    print(f"  recorded {ok} host-health samples")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default="http://localhost:5000",
                    help="the running seeded app (default: %(default)s)")
    ap.add_argument("--ids", type=int, nargs="*", default=DEFAULT_IDS,
                    help="detection ids to pre-triage")
    ap.add_argument("--out", default=DEFAULT_OUT,
                    help="where to freeze the chat replies (default: %(default)s)")
    ap.add_argument("--skip-chat", action="store_true")
    ap.add_argument("--only", choices=["triage", "report"],
                    help="generate only this kind. Reports are one completion "
                         "each; triage is a tool loop and costs several times "
                         "more, so '--only report' buys the most coverage when "
                         "the provider is rate-limiting.")
    ap.add_argument("--metrics-samples", type=int, default=30,
                    help="host-health samples to record (default: %(default)s)")
    args = ap.parse_args()

    client = Client(args.base_url)
    print(f"signing in at {args.base_url}")
    client.login()

    if args.metrics_samples:
        print(f"\nrecording {args.metrics_samples} host-health samples "
              f"(~1s each)")
        record_metrics(client, args.metrics_samples)

    ids = suspicious_ids(client, args.ids)
    kinds = (args.only,) if args.only else ("triage", "report")
    print(f"\npre-generating {' + '.join(kinds)} for {len(ids)} detections "
          f"(this bills Groq and takes a while)")
    failed = generate(client, ids, kinds)
    if failed:
        print(f"  ({failed} call(s) did not land -- re-run to fill the gaps; "
              f"already-cached work is not re-billed)")

    if args.skip_chat:
        print("\nskipping chat (--skip-chat)")
        return 0

    print(f"\nfreezing {len(QUESTIONS)} chat answers")
    frozen = ask(client, QUESTIONS)
    if not frozen:
        sys.exit("no chat answers were captured -- refusing to write an empty sidecar")

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump({"generated_from": args.base_url, "answers": frozen}, fh,
                  indent=1, ensure_ascii=False)
        fh.write("\n")
    print(f"\nwrote {len(frozen)} frozen answers -> "
          f"{os.path.relpath(args.out, REPO)}")
    print("next: python scripts/export_demo_data.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
