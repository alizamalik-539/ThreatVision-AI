/* Static-demo shim for the SecOps-AI console.
 *
 * The GitHub Pages demo runs the REAL console -- console.js and console.css are
 * copied verbatim from static/ at export time and are not edited here. There is
 * no server behind them, so this file stands in for the one:
 *
 *   - window.fetch is intercepted for the console's known endpoints and answers
 *     from demo-data.json, which was exported from a real seeded pipeline run.
 *   - io() returns a fake socket that replays recorded detections, metrics and
 *     log lines on a timer, so the feed, map pings and counters move the way
 *     they did during the run.
 *   - window.open is redirected for the report view, which is a real rendered
 *     report saved as a static page.
 *
 * Nothing here calls a network service and there is no API key: the triage
 * reports, incident reports and chat answers are the cached output the real
 * pipeline produced, frozen at export time. Anything the demo does not have is
 * reported as unavailable rather than invented.
 *
 * Loaded BEFORE console.js (both deferred, so order is preserved).
 */
"use strict";

(function () {
    const DATA_URL = "demo-data.json";
    const GEOJSON_URL = "demo-assets/world.geojson";
    const REPORT_PAGE = (id) => `demo-reports/${id}.html`;

    /* Everything the console asks for is gated on this one load. The stubs
       await it, so console.js can fire its requests immediately as usual. */
    let DATA = null;
    const READY = fetch(DATA_URL)
        .then((r) => {
            if (!r.ok) throw new Error(`demo-data.json: HTTP ${r.status}`);
            return r.json();
        })
        .then((d) => { DATA = d; return d; })
        .catch((e) => {
            console.error("demo data failed to load:", e);
            document.documentElement.classList.add("demo-data-failed");
            throw e;
        });

    const json = (body, status = 200) => new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
    });

    /* ---------- replay state ---------- */

    const REPLAY = { detIdx: 0, ppsIdx: 0, metricIdx: 0, logIdx: 0 };

    /* Recorded packets-per-second, derived at export time from the seeded
       flows' own timestamps and packet counts -- a real rate from the run, not
       a decorative number. Walked one step per /stats poll. */
    function nextPps() {
        const series = (DATA.replay && DATA.replay.pps_series) || [];
        if (!series.length) return 0;
        const v = series[REPLAY.ppsIdx % series.length];
        REPLAY.ppsIdx++;
        return v;
    }

    /* ---------- endpoint handlers ---------- */

    function getStats() {
        return json(Object.assign({}, DATA.stats, { packets_per_sec: nextPps() }));
    }

    /* ---------- which detections actually have cached AI ----------
     * Generation is bounded by provider quota, so only some detections carry a
     * cached triage or report. Rather than let a visitor click into an empty
     * modal, the buttons for missing content are removed from the DOM (see
     * gateRowActions). These helpers are the single source of truth for that.
     */
    const hasTriage = (id) => Boolean(DATA.triage[String(id)]);
    const hasReport = (id) => DATA.reports.includes(Number(id));
    const hasAnyAI = (d) => hasTriage(d.id) || hasReport(d.id);

    /* console.js renders no id into the DOM, so rows are matched back to their
       detection by the three values it does render. Same IP, same second and
       same confidence is the same flow for practical purposes. */
    const rowKey = (ip, time, conf) => `${ip}|${time}|${conf}`;

    function detectionKey(d) {
        const t = String(d.timestamp || "").match(/\d{2}:\d{2}:\d{2}/);
        const conf = d.cnn_confidence === undefined || d.cnn_confidence === null
            ? "" : Number(d.cnn_confidence).toFixed(2);
        return rowKey(d.src_ip, t ? t[0] : String(d.timestamp || ""), conf);
    }

    function getDetections(params) {
        const page = parseInt(params.get("page") || "1", 10);
        const size = parseInt(params.get("page_size") || "40", 10);
        const verdict = params.get("verdict");
        let rows = DATA.detections;
        if (verdict) rows = rows.filter((d) => d.cnn_verdict === verdict);

        // Surface the detections that have cached AI first, so the rows a
        // visitor reaches for are the ones that open something real. Stable:
        // everything else keeps its original newest-first order, and nothing
        // is removed -- the full run is still in the feed.
        rows = [...rows.filter(hasAnyAI), ...rows.filter((d) => !hasAnyAI(d))];

        const start = (page - 1) * size;
        return json({
            items: rows.slice(start, start + size),
            total: rows.length,
            page,
            page_size: size,
        });
    }

    function getLogs(params) {
        const page = parseInt(params.get("page") || "1", 10);
        const size = 50;
        const start = (page - 1) * size;
        return json(DATA.logs.slice(start, start + size));
    }

    function postTriage(id) {
        const t = DATA.triage[id];
        if (!t) {
            return json({
                error: "triage not available in this demo",
                reason: "this detection was not part of the recorded run's " +
                        "triage set -- the live console would generate it here",
            }, 503);
        }
        return json({ triage: t, cached: true, detection_id: Number(id) });
    }

    function postReport(id) {
        if (!DATA.reports.includes(Number(id))) {
            return json({
                error: "report not available in this demo",
                reason: "this detection was not part of the recorded run's " +
                        "report set -- the live console would generate it here",
            }, 503);
        }
        return json({ report_id: Number(id), cached: true });
    }

    /* Frozen Q&A. Retrieval in the real console is BM25 (lexical), and these
       answers are its real output for these questions. Match the visitor's
       question to the closest frozen one by token overlap; if nothing is close,
       say so plainly instead of answering from nowhere. */
    const tokens = (s) => new Set(String(s).toLowerCase().match(/[a-z0-9.]+/g) || []);

    function bestAnswer(message) {
        const q = tokens(message);
        let best = null, bestScore = 0;
        for (const a of DATA.chat) {
            const t = tokens(a.question);
            let hits = 0;
            for (const w of q) if (t.has(w)) hits++;
            const score = hits / Math.max(1, Math.min(q.size, t.size));
            if (score > bestScore) { bestScore = score; best = a; }
        }
        return bestScore >= 0.45 ? best : null;
    }

    function postChat(body) {
        let message = "";
        try { message = JSON.parse(body || "{}").message || ""; } catch { /* ignore */ }
        const hit = bestAnswer(message);
        if (hit) return json({ response: hit.response, citations: hit.citations });
        const available = DATA.chat.map((a) => `  · ${a.question}`).join("\n");
        return json({
            response:
                "**This is a static demo** — the operator chat here replays " +
                "answers that the real pipeline generated, so it can only " +
                "answer the questions that were recorded:\n\n" + available +
                "\n\nIn the live console this question would run BM25 retrieval " +
                "over the incident history and answer from whatever it found.",
            citations: [],
        });
    }

    /* ---------- fetch interception ---------- */

    const realFetch = window.fetch.bind(window);

    window.fetch = async function (input, init) {
        const url = typeof input === "string" ? input : (input && input.url) || "";
        const method = ((init && init.method) || "GET").toUpperCase();

        // Not one of ours (demo-data.json itself, the geojson passthrough).
        if (!url.startsWith("/")) return realFetch(input, init);

        await READY;
        const u = new URL(url, window.location.href);
        const path = u.pathname;
        const p = u.searchParams;

        if (path === "/static/data/world.geojson") return realFetch(GEOJSON_URL);
        if (path === "/stats") return getStats();
        if (path === "/threat-map") return json(DATA.threat_map);
        if (path === "/attack-coverage") return json(DATA.attack_coverage);
        if (path === "/detections") return getDetections(p);
        if (path === "/logs") return getLogs(p);
        if (path === "/telemetry") return json(DATA.telemetry || []);
        if (method === "POST" && path === "/chat") return postChat(init && init.body);

        let m = path.match(/^\/triage\/(\d+)$/);
        if (m && method === "POST") return postTriage(m[1]);
        m = path.match(/^\/report\/(\d+)$/);
        if (m && method === "POST") return postReport(m[1]);

        return json({ error: "not available in the static demo", path }, 404);
    };

    /* The report view is a real rendered report saved as a static page. */
    const realOpen = window.open.bind(window);
    window.open = function (url, ...rest) {
        const m = String(url || "").match(/^\/report\/(\d+)\/view$/);
        return realOpen(m ? REPORT_PAGE(m[1]) : url, ...rest);
    };

    /* ---------- fake socket ---------- */

    const handlers = new Map();
    const emit = (event, payload) => {
        for (const fn of handlers.get(event) || []) {
            try { fn(payload); } catch (e) { console.error(e); }
        }
    };

    window.io = function () {
        return {
            on(event, fn) {
                if (!handlers.has(event)) handlers.set(event, []);
                handlers.get(event).push(fn);
            },
            emit() { /* the demo has nowhere to send */ },
            disconnect() { /* no-op */ },
        };
    };

    READY.then(() => {
        emit("connect");

        // Recorded detections, replayed in the order they were classified.
        // The run replayed the benign capture first and the attack capture
        // second, so entering at index 0 means minutes of normal rows before
        // anything interesting arrives. Enter at the first suspicious flow
        // instead: same recorded sequence, same order, it just wraps around to
        // the benign traffic afterwards rather than before.
        const det = DATA.replay.feed || [];
        const firstSus = det.findIndex((d) => d.cnn_verdict === "suspicious");
        REPLAY.detIdx = firstSus > 0 ? firstSus : 0;
        if (det.length) {
            setInterval(() => {
                const d = det[REPLAY.detIdx % det.length];
                REPLAY.detIdx++;
                emit("cnn_verdict", {
                    ip: d.src_ip,
                    country: d.country,
                    verdict: d.cnn_verdict,
                    confidence: d.cnn_confidence,
                    summary: d.summary,
                    technique_id: d.technique_id,
                    technique_name: d.technique_name,
                    tactic: d.tactic,
                    abuse_score: d.abuse_score,
                    rep_reports: d.rep_reports,
                    lat: d.lat,
                    lon: d.lon,
                });
            }, 2200);
        }

        // Recorded host metrics from the same run.
        const metrics = DATA.replay.metrics || [];
        if (metrics.length) {
            const pushMetrics = () => {
                const m = metrics[REPLAY.metricIdx % metrics.length];
                REPLAY.metricIdx++;
                emit("update_metrics", m);
            };
            pushMetrics();
            setInterval(pushMetrics, 2000);
        }

        // Recorded pipeline log lines.
        if (DATA.logs.length) {
            setInterval(() => {
                const entry = DATA.logs[REPLAY.logIdx % DATA.logs.length];
                REPLAY.logIdx++;
                emit("new_log", entry);
            }, 3500);
        }
    });

    /* ---------- no dead-end actions ----------
     * console.js offers triage and report on every suspicious row that has an
     * id, which is correct against a live backend that can generate both on
     * demand. This demo can only serve what was generated ahead of time, so a
     * button with nothing behind it is removed rather than left to open an
     * empty modal. Done in the DOM, here, because console.js is copied
     * verbatim from the shipped console and must not be forked.
     *
     * Fails closed: a row that cannot be matched back to a detection loses
     * both buttons.
     */
    function gateRowActions() {
        const feed = document.getElementById("feed");
        if (!feed || !DATA) return;

        const index = new Map();
        for (const d of DATA.detections) {
            if (d.cnn_verdict !== "suspicious") continue;
            index.set(detectionKey(d),
                      { triage: hasTriage(d.id), report: hasReport(d.id) });
        }

        for (const row of feed.querySelectorAll(".feed-row")) {
            const triageBtn = [...row.querySelectorAll(".btn-triage")]
                .find((b) => b.textContent === "triage");
            const reportBtn = row.querySelector(".btn-report");
            if (!triageBtn && !reportBtn) continue;      // replayed row, no actions
            if (row.dataset.demoGated === "1") continue; // already handled

            const ip = row.querySelector(".feed-ip");
            const time = row.querySelector(".feed-time");
            const conf = row.querySelector(".feed-conf");
            const entry = ip && time && conf
                ? index.get(rowKey(ip.textContent, time.textContent, conf.textContent))
                : null;

            if (!entry || !entry.triage) if (triageBtn) triageBtn.remove();
            if (!entry || !entry.report) if (reportBtn) reportBtn.remove();
            row.dataset.demoGated = "1";
        }
    }

    document.addEventListener("DOMContentLoaded", () => {
        READY.then(() => {
            const feed = document.getElementById("feed");
            if (!feed) return;
            gateRowActions();
            new MutationObserver(gateRowActions).observe(feed, { childList: true });

            /* The replay prepends a row every couple of seconds and console.js
               trims the feed to one page, so after ~40 rows every detection
               loaded from the API would have scrolled out and nothing would be
               clickable. Re-pull page 1 periodically to keep real, actionable
               detections in reach. Only when the visitor is on page 1, so
               paging and filtering are never yanked out from under them. */
            setInterval(() => {
                if (typeof FEED !== "undefined" && FEED.page === 1
                        && typeof refreshFeed === "function") {
                    refreshFeed();
                }
            }, 45000);
        });
    });

    /* ---------- honesty: never say "sensor live" ----------
     * console.js sets the indicator to "sensor live" whenever /stats answers,
     * which is true of a running sensor and false of a recording. The console
     * is copied verbatim and must not be edited, so correct the label here.
     */
    const LIVE_LABEL = "replay · recorded run";
    document.addEventListener("DOMContentLoaded", () => {
        const label = document.getElementById("live-label");
        const dot = document.getElementById("live-indicator");
        if (!label) return;
        const fix = () => {
            if (label.textContent !== LIVE_LABEL) label.textContent = LIVE_LABEL;
            if (dot && dot.dataset.state !== "live") dot.dataset.state = "live";
        };
        fix();
        new MutationObserver(fix).observe(label, {
            childList: true, characterData: true, subtree: true,
        });
    });

    /* Clickable suggestions for the frozen questions -- without them a visitor
       has to guess what the recording can answer. */
    document.addEventListener("DOMContentLoaded", () => {
        READY.then(() => {
            const hint = document.querySelector("#chat-box .chat-hint");
            if (!hint || !DATA.chat.length) return;
            hint.textContent = "Recorded answers from the real pipeline — pick one:";
            const wrap = document.createElement("div");
            wrap.className = "demo-suggestions";
            for (const a of DATA.chat) {
                const b = document.createElement("button");
                b.className = "demo-suggestion";
                b.textContent = a.question;
                b.addEventListener("click", () => {
                    const input = document.getElementById("chat-input");
                    input.value = a.question;
                    document.getElementById("chat-send").click();
                });
                wrap.appendChild(b);
            }
            hint.appendChild(wrap);
        });
    });
})();
