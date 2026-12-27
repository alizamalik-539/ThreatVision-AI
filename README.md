# ThreatVision-AI
### Real-Time Network Flow Threat Detection & AI-Powered SOC Triage

<p align="center">
  <a href="https://zaidzyy.github.io/SecOps-AI/"><b>ThreatVision-AI — Project Demo</b></a>
</p>

<p align="center">
  <img src="https://github.com/user-attachments/assets/be243b05-84c4-48a2-82c9-2d9579e438da" alt="ThreatVision-AI demonstration video" />
</p>

<p align="center">
  <sub>Video made entirely using Hyperframes × Claude Code</sub>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10%2B-blue" alt="Python 3.10+" />
  <img src="https://img.shields.io/badge/ML-Scikit--learn-orange" alt="Scikit-learn" />
  <img src="https://img.shields.io/badge/Detection-Real--Time-red" alt="Real-time detection" />
  <img src="https://img.shields.io/badge/AI-Groq-purple" alt="Groq AI" />
  <img src="https://img.shields.io/badge/Interface-SOC%20Console-black" alt="SOC Console" />
  <img src="https://img.shields.io/badge/Tests-265%20passing-brightgreen" alt="265 tests passing" />
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License" />
</p>

---

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Headline Model Metrics](#headline-model-metrics)
- [Quickstart](#quickstart)
- [SOC Console](#soc-console)
- [AI-Powered Security Analysis](#ai-powered-security-analysis)
- [System Architecture](#system-architecture)
- [Threat Detection Engine](#threat-detection-engine)
- [MITRE ATT&CK Attribution](#mitre-attck-attribution)
- [Technology Stack](#technology-stack)
- [Installation](#installation)
- [Docker Deployment](#docker-deployment)
- [Configuration](#configuration)
- [IP Reputation Enrichment](#ip-reputation-enrichment)
- [Data Model and API](#data-model-and-api)
- [Testing and Validation](#testing-and-validation)
- [Security Considerations](#security-considerations)
- [Project Scope and Limitations](#project-scope-and-limitations)
- [License](#license)
- [Developer](#developer)

---

## Overview

**ThreatVision-AI** is a real-time network-flow threat detection and AI-assisted security operations platform. It captures live network traffic or replays PCAP files through the same processing pipeline, aggregates packets into bidirectional flows, and evaluates those flows using a **gradient-boosted classifier trained in-repository on CIC-IDS-2017**.

Suspicious flows are passed to a second-stage model for attack-family attribution and mapping to **MITRE ATT&CK** techniques. The system enriches network observations with third-party IP reputation data and provides an AI-assisted investigation layer powered by Groq.

The platform combines:

- Real-time packet capture and PCAP replay.
- Bidirectional network-flow aggregation.
- Machine-learning-based threat classification.
- Two-stage attack-family and ATT&CK attribution.
- Third-party IP reputation enrichment.
- A real-time SOC dashboard with a threat map and detection feed.
- Bounded AI triage, retrieval-grounded operator chat, and incident reports.
- Throttled outbound webhook alerting.

### AI grounding and reliability

All three LLM-powered features follow the same grounding rule: **AI outputs are based only on real data already available to the system.**

Retrieved citations are checked in code against the records actually retrieved. Missing information is identified instead of invented, and AI-generated content is clearly labelled as advisory.

The AI layer does not decide whether a flow is malicious and cannot change the detector's verdict, severity, confidence, or model-generated classification.

### Demo behavior

The demonstration uses prerecorded data from a real pipeline run. It does not perform live packet capture or make live LLM calls. The project page serves as the application's front door at `/`, while the operator console is available at `/console` behind the login gate.

---

## Key Features

| Feature | Description |
|---|---|
| Real-time traffic capture | Captures network packets using Scapy on the host machine. |
| PCAP replay | Replays packet captures through the same processing path used for live traffic. |
| Flow aggregation | Groups packets into bidirectional network flows and extracts six flow features. |
| ML threat detection | Uses an in-repository gradient-boosted classifier trained on CIC-IDS-2017. |
| Two-stage classification | Separates suspicious-flow detection from attack-family attribution. |
| MITRE ATT&CK mapping | Maps attributed attack families to curated ATT&CK techniques. |
| IP reputation | Enriches public IP addresses using AbuseIPDB or blocklist.de. |
| SOC dashboard | Displays live detection events, traffic metrics, a threat map, and ATT&CK coverage. |
| AI triage | Uses a bounded Groq tool-use loop to produce evidence-grounded advisory analysis. |
| Operator chat | Uses BM25 retrieval over incident history to answer operator questions with citations. |
| Incident reports | Generates structured reports using database-backed facts and AI-written synthesis. |
| Webhook alerting | Sends throttled alerts for selected critical events. |
| Local demo environment | Uses Docker Compose to replay captures and seed the dashboard. |

---

## Headline Model Metrics

Both models were evaluated on the same CIC-IDS-2017 held-out test split. Each model was measured at its own best operating point under the same false-positive-rate budget.

| Model | Operating Point | Benign FPR | Macro Recall | Weighted Recall | F1 |
|---|---|---:|---:|---:|---:|
| **GBT — shipped model** | α = 0.5, threshold = 0.95 | **0.15%** | **0.723** | **0.974** | **0.985** |
| Conv1D — baseline | α = 0.15, threshold = 0.65 | 0.98% | 0.294 | 0.596 | 0.727 |

**Evaluation scope:** These figures come from the CIC-IDS-2017 held-out test split, not from a live network. No live-network false-positive rate is claimed.

### What the detector is designed to detect

The six model features describe flow volume and shape. Consequently, the detector is designed for volumetric and rate-based activity, including:

- DDoS.
- DoS variants.
- FTP and SSH brute-force traffic.
- Port scanning.

Measured recall across the in-scope attack families is approximately 0.93–0.99.

The detector does **not** claim reliable detection of content-based attacks such as web XSS, SQL injection, or infiltration. These attacks may resemble benign traffic when evaluated only through packet and byte statistics.

The full per-class evaluation is documented in [Threat Detection Engine](#threat-detection-engine).

---

## Quickstart

### Requirements

- Docker and Docker Compose.
- Python 3.10+ for local development and testing.
- Git.
- Optional: Groq API key for AI features.
- Optional: AbuseIPDB API key for richer IP reputation data.

### Start the application

```bash
docker compose up
```

Open the console at:

```text
http://localhost:5000
```

Navigate to `/console`, register an operator account, and log in.

On first boot, Docker Compose replays two captures through the real detection pipeline, so the console opens with demonstration data already populated.

### Run the test suite

```bash
pytest -q
```

The project includes **265 tests** and does not require `.env` credentials or external API keys to run the test suite.

The tests cover pipeline ordering, model-serving fidelity, authentication, AI grounding rules, and privacy-related restrictions on demo exports.

---

## SOC Console

The SOC console provides a self-contained interface for monitoring network activity and investigating suspicious flows.

![ThreatVision-AI SOC console overview](docs/screenshots/console-overview.jpg)

*The console after a fresh Docker Compose startup. The demo seed replays benign public-IP traffic alongside an in-scope attack capture, populating the map, detection feed, ATT&CK badges, and investigation actions.*

### Dashboard components

The console is organized into four functional areas:

1. **Stat strip**
   - Packets per second.
   - Captured and dropped packets.
   - Unique IP addresses.
   - Classified flows.
   - Suspicious detections.

2. **Threat map and detection feed**
   - Geographical threat visualization.
   - Suspicious-flow verdict badges.
   - MITRE ATT&CK technique labels.
   - Detection confidence.
   - Suspicious-only filtering.
   - Per-detection triage and report actions.
   - WebSocket updates for new detections.

3. **Traffic and host monitoring**
   - Traffic-rate charts.
   - Top traffic origins.
   - CPU, RAM, and disk health charts.

4. **Investigation and coverage**
   - ATT&CK technique coverage.
   - Unattributed detection count.
   - Grounded operator chat.
   - Event log.

### Offline frontend

The dashboard is designed to render without external frontend dependencies:

- Hand-written CSS and vanilla JavaScript.
- Vendored Chart.js and Socket.IO client libraries under `static/`.
- Bundled world GeoJSON rendered as SVG using an equirectangular projection.
- No CDN framework or external map tile server.

A fresh clone can render the complete console offline. The API tests verify that every `src` and `href` served by `/console` points to a local asset.

Additional screenshots are available in `docs/screenshots/`.

---

## AI-Powered Security Analysis

ThreatVision-AI provides three separate AI-assisted investigation features. Each operates on existing system data and is advisory rather than authoritative.

### 1. AI triage — bounded agent

![AI triage modal](docs/screenshots/triage-modal.jpg)

AI triage provides an on-demand assessment of an individual detection.

It uses a Groq tool-use loop with a strict maximum of **five tool calls**, followed by forced synthesis.

Available tools are limited to real local or configured data sources:

- IP reputation.
- Related network flows.
- Previous detections.
- Curated MITRE ATT&CK playbooks.

Evidence that references a tool that did not execute is discarded in code. The resulting triage report is cached on the detection, so reopening the same report does not trigger another LLM request.

### 2. Operator chat — BM25 retrieval

![ATT&CK coverage and grounded operator chat](docs/screenshots/attack-coverage-and-chat.jpg)

Operator chat answers questions using retrieved incident history.

Its retrieval process:

- Uses Okapi BM25 over the detections table.
- Scores questions against the complete detections table.
- Rebuilds its index from SQLite in milliseconds.
- Delta-syncs changes before each answer.
- Returns citations for the retrieved incidents.
- Explicitly reports when retrieval produces no relevant records.

The implementation deliberately uses **BM25 rather than vector or embedding search**. Network incident data often contains exact IP addresses, ports, ATT&CK IDs, and country names. Exact-term matching is particularly useful for questions involving literal indicators such as `131.203.88.83`.

The retrieval layer uses a one-method interface, allowing a future embedding backend if the corpus grows to contain more natural-language material.

If retrieval fails, the system falls back to recent-log context and labels that fallback. If Groq is unavailable, chat returns a clean unavailable response rather than crashing.

### 3. Incident reports

![Incident report print view](docs/screenshots/incident-report.jpg)

Incident reports combine structured database evidence with AI-generated narrative synthesis.

A report can include:

- Detection details, including the five-tuple, verdict, confidence, and flow statistics.
- Stored MITRE ATT&CK attribution and the corresponding curated playbook.
- Cached AI triage, when available.
- Third-party IP reputation recorded at classification time.
- Related flows and suspicious source-IP history.
- A chronological incident timeline.
- An indicator-of-compromise table.

**Factual report sections are generated directly from database rows.** The LLM does not generate the timeline, IOC table, ATT&CK mapping, reputation values, activity counts, or data-gap records.

A Groq call is used only for the executive summary, narrative, severity, and playbook-based recommended actions. Missing information is listed under **Known data gaps**.

#### Report generation and export

| Endpoint | Purpose |
|---|---|
| `POST /report/<id>` | Generates or returns the cached report. |
| `GET /report/<id>.md` | Downloads the cached Markdown report. |
| `GET /report/<id>/view` | Displays a print-optimized HTML report. |

Markdown is the primary export format and requires no additional PDF dependency.

For PDF output, use the browser's **Print → Save as PDF** option.

Both GET routes serve only an already cached report. They do not generate a new report or trigger an LLM call. If Groq is unavailable, report generation returns a clean `503` response.

### 4. Outbound alerting

ThreatVision-AI supports optional outbound alerts through a generic JSON webhook.

Configure:

```env
SECOPS_ALERT_WEBHOOK=https://your-webhook-url
```

Slack and Discord incoming webhooks are supported. The payload includes `text` for Slack, `content` for Discord, and a structured `alert` object for other webhook consumers.

Two event types can trigger alerts:

| Event | Trigger |
|---|---|
| Corroborated detection | Suspicious verdict with confidence ≥ 0.99 and third-party abuse score ≥ 50. |
| New ATT&CK technique | First observation of a particular technique by the running process. |

Alerts are throttled to **one per source IP and technique per five-minute window**.

Delivery failures are logged and swallowed. Failed alerts are not retried, preventing repeated delivery failures from creating an alert storm. Alerting is disabled by default; an unset webhook causes no outbound HTTP request.

---

## System Architecture

ThreatVision-AI consists of three primary layers:

1. A flow-sharded packet ingestion and enrichment pipeline.
2. A two-stage tree-based threat detection system.
3. An AI-assisted investigation layer built over stored detection results.

The shipped inference path uses gradient-boosted trees. The Conv1D network is a documented baseline and is not used for live inference.

### Architecture diagram

```mermaid
flowchart TD
    CAP(["Live NIC sniffing / PCAP replay<br/>Packet parsing and flow-key extraction"])

    subgraph INGEST["Ingestion — sharded, single writer"]
        Q["Bounded capture queue<br/>Shard = hash(flow_key) % N<br/>Full queue → drop and count"]
        W["Enrichment workers<br/>Geo and reputation lookups<br/>TTL caching"]
        FT["Bidirectional flow tracker<br/>Six features per flow"]
        Q --> W --> FT
    end

    subgraph DETECT["Detection — two stages"]
        S1{"Stage 1 — GBT gate<br/>α = 0.5, threshold = 0.95"}
        S2["Stage 2 — attack-family attributor<br/>Suspicious flows only<br/>Curated ATT&CK lookup"]
        S1 -- Suspicious --> S2
    end

    V["Classified flow<br/>Verdict, confidence, geo,<br/>reputation and ATT&CK"]
    DBW["Single batched database writer<br/>WAL"]
    DB[("system_metrics.db<br/>Telemetry and detections")]
    AL["Throttled webhook alerts<br/>Critical events"]
    AI["Groq AI layer<br/>Bounded triage, BM25 chat,<br/>incident reports"]
    UI["SOC console<br/>Detection feed and threat map"]

    CAP --> Q
    FT --> S1
    S1 -- Normal --> V
    S2 --> V
    V --> DBW --> DB
    V --> AL
    V -- WebSocket --> UI
    DB --> AI --> UI
```

### Detection pipeline

The detection system separates maliciousness classification from attack attribution.

**Stage 1 — binary GBT gate**

The primary gradient-boosted classifier decides whether a flow is normal or suspicious at the selected operating threshold.

**Stage 2 — attack-family attribution**

Only flows flagged as suspicious reach the second-stage model. This model predicts an attack family, which is mapped to a MITRE ATT&CK technique through a curated static lookup.

The attributor does not override the Stage-1 verdict.

### Flow-sharded ingestion

The pipeline in `pipeline.py` uses flow-key sharding to preserve flow ordering while allowing concurrent enrichment.

Its components include:

- A bounded packet-capture queue.
- Shard assignment using `hash(flow_key) % N`.
- Per-shard enrichment workers.
- TTL-cached geolocation and reputation lookups.
- Bidirectional flow aggregation.
- A single batched database writer.
- Concurrent system-metric tracking.
- WebSocket telemetry streaming.

If the capture queue is full, packets are dropped and the event is counted.

### Pipeline benchmark

The reported **24.8× improvement over synchronous processing** comes from a controlled benchmark, not a live-network performance guarantee.

The benchmark in `scripts/bench_pipeline.py` replays a 4,800-packet capture containing 300 unique public IP addresses. Geo and reputation network lookups are stubbed at a fixed simulated latency of 10 ms.

| Processing approach | Throughput | HTTP calls |
|---|---:|---:|
| Synchronous processing | 38.6 packets/sec | 5,701 |
| Staged pipeline | 958.4 packets/sec | 602 |

The improvement comes from staged processing and TTL caching, which collapses repeated lookups.

This is a controlled benchmark rather than a live-traffic measurement. The simulated latency is deliberately conservative, and the result should not be compared directly with separately measured flow-sharding throughput. Sharding was introduced primarily to correct flow ordering, not as a throughput optimization.

---

## Threat Detection Engine

Network packets are first aggregated into bidirectional flows. The resulting flow features are passed through the model-serving path:

```text
flow_tracker.py → feature extraction → cnn_engine.py → verdict
```

### Why the borrowed CNN model is not used

The project originally included the borrowed `Keyven/SecIDS-CNN` model, distributed as `SecIDS-CNN.h5`.

Its expected input was a 10-feature vector, but the upstream implementation did not publish the required feature names, feature ordering, or scaler. Its `preprocess_data()` function was an empty placeholder.

Feeding the project's own flow features into that model would produce potentially misleading predictions.

Instead, ThreatVision-AI trains and ships its own models using the exact flow features emitted by its tracker. `SecIDS-CNN.h5` has been removed from the inference path and is not shipped with the repository.

### In-repository models

The training script `train_flow_model.py` produces two models:

| Model | Role | Runtime use |
|---|---|---|
| Gradient-boosted trees | Primary flow classifier | Shipped for inference |
| Compact Conv1D | Comparative baseline | Not used for live inference |

The gradient-boosted model is used because it performs better on the low-dimensional tabular flow features used by this project.

### Operating-point selection

The operating point is selected using a validation frontier rather than an arbitrary threshold.

Training evaluates:

- Class-weighting strength: \(w \propto 1/n^\alpha\), with α from 0 to 0.5.
- Decision thresholds from 0.5 to 0.95.
- A maximum benign false-positive-rate budget of 1%.

The selected operating point maximizes macro attack recall while respecting the FPR budget.

The shipped configuration is:

```text
α = 0.5
threshold = 0.95
```

The selection is performed on a validation split and reported on a held-out test split that is not used to choose the operating point.

Full frontier results are stored in `models/metrics.json`.

### Per-flow false-positive evaluation

False positives are measured per flow, not per unique feature shape.

A common benign feature shape can represent thousands of real flows. Counting each unique shape equally can hide the operational impact of false positives.

The evaluation therefore weights each benign shape by its real multiplicity in the dataset.

### Split methodology

| Evaluation split | Meaning | GBT F1 | Conv1D F1 |
|---|---|---:|---:|
| Deduplicated and stratified held-out test | Headline evaluation; duplicate flows cannot span splits | **0.985** | 0.727 |
| Random stratified | Optimistic upper bound; duplicate bursts may leak | 0.940 | 0.421 |
| Grouped by source IP | Degenerate split; one IP emits 99.6% of attacks | 0.001 | 0.000 |

On the headline split, the GBT confusion matrix is:

```text
TN = 149,120
FP = 252
FN = 1,667
TP = 63,438
```

The Conv1D baseline produces:

```text
TN = 146,485
FP = 2,887
FN = 26,306
TP = 38,799
```

At their respective tuned operating points, the baseline misses substantially more attacks and generates substantially more false positives.

### Feature alignment and leakage checks

All six model features were individually evaluated using univariate AUC and a one-split decision stump.

The strongest single feature, `protocol`, achieved a stump AUC of 0.72. None of the six features reached the 0.98 flag threshold.

This check helps identify whether the model's results are dominated by a single potentially leaked feature.

### Why TCP flag features were removed

TCP flag features were previously adjusted to match the binary-presence encoding used by CIC-IDS-2017. However, matching the encoding did not guarantee matching the meaning.

For example, CIC-IDS-2017 PortScan records can have `syn=rst=ack=0`, while a real port scan on the network sets SYN flags.

The model could therefore learn a dataset-specific relationship that did not transfer to real traffic.

The deployed model uses only the six features whose training and serving semantics match:

- Duration.
- Protocol.
- Forward packet count.
- Backward packet count.
- Forward byte count.
- Backward byte count.

The flow tracker still records TCP flags for TCP teardown detection, but they are not model inputs.

### Serving fidelity

`tests/test_feature_alignment.py` evaluates a committed 452-row CIC-IDS-2017 fixture through the live path:

```text
flow_tracker → cnn_engine
```

It checks that live predictions match the offline model's predictions across every fixture row and that the reproduced probabilities differ by less than \(10^{-4}\).

This verification does not require downloading the full dataset.

### Per-class detection scope

The following table reports Stage-1 recall at the shipped operating point: α = 0.5 and threshold = 0.95, using the deduplicated and stratified held-out test split.

| In-scope attack family | Test samples | Recall |
|---|---:|---:|
| DDoS | 25,312 | 0.990 |
| DoS slowloris | 905 | 0.989 |
| DoS Slowhttptest | 1,044 | 0.978 |
| DoS Hulk | 33,427 | 0.975 |
| DoS GoldenEye | 1,960 | 0.958 |
| FTP-Patator | 829 | 0.995 |
| SSH-Patator | 622 | 0.929 |
| PortScan | 337 | 0.944 |

The following classes are shown for evaluation transparency, not as product detection claims.

| Out-of-scope or incidental class | Test samples | Recall |
|---|---:|---:|
| Web Attack – Brute Force | 270 | 0.093 |
| Web Attack – XSS | 132 | 0.008 |
| Web Attack – SQL Injection | 3 | 0.333 |
| Bot | 254 | 0.925 |
| Infiltration | 8 | 0.500 |
| Heartbleed | 2 | 0.500 |

**Interpretation:**

- The in-scope classes are volumetric or rate-based attacks.
- Content-based web attacks cannot reliably be distinguished using only packet and byte statistics.
- The Bot result is incidental to this dataset and is not a general command-and-control detection claim.
- Heartbleed, SQL Injection, and Infiltration have too few test samples for their recall values to be meaningful.

Macro recall is 0.723, while weighted recall is 0.974. The difference reflects the detector's deliberately limited scope.

### Reproduce training

```bash
python train_flow_model.py --parquet path/to/CICIDS_Flow.parquet
```

### PCAP replay

Live sniffing and replay share the same processing path.

```bash
python app_groq.py --replay samples/heartbleed-excerpt.pcap
```

The `replay_pcap()` function reuses `_ingest_packet_flows` and `_handle_completed_flow`, so replayed verdicts are persisted and emitted through the same pipeline.

The in-scope volumetric proof capture is:

```text
samples/dos-volumetric.pcap
```

It contains reconstructed volumetric attack flow shapes from CIC-IDS-2017, including DDoS, DoS variants, and PortScan, alongside benign flows.

Regenerate it with:

```bash
python scripts/make_dos_pcap.py
```

---

## MITRE ATT&CK Attribution

ThreatVision-AI uses a separate second-stage model for attack-family attribution.

### Two-stage design

**Stage 1 — detection**

The binary GBT classifier determines whether a flow is normal or suspicious. It is the only component responsible for deciding the suspicious verdict.

**Stage 2 — attribution**

The multi-class GBT attributor, trained by `train_attributor.py` and stored as `models/secids_attributor.joblib`, runs only on Stage-1 suspicious flows.

It predicts an attack family using the same six transferable features. A curated static lookup in `attack_mapping.py` maps the predicted family to a MITRE ATT&CK technique.

Technique IDs and names are verified against the official ATT&CK source. An LLM is not used to generate technique IDs.

### Family-to-technique mapping

| Attack family | CIC-IDS-2017 classes | ATT&CK technique | Tactic |
|---|---|---|---|
| Port scan | PortScan | T1046 — Network Service Discovery | Discovery |
| DDoS | DDoS | T1498 — Network Denial of Service | Impact |
| DoS | Hulk, GoldenEye, slowloris, Slowhttptest | T1499 — Endpoint Denial of Service | Impact |
| Brute force | FTP/SSH-Patator | T1110 — Brute Force | Credential Access |
| Botnet | Bot | T1071 — Application Layer Protocol | Command and Control |
| Web attack | Brute Force, XSS, SQLi | T1190 — Exploit Public-Facing Application | Initial Access |

### Attribution evaluation

On the held-out deduplicated test split:

- Argmax macro-F1: **0.949** across seven families.
- Accuracy when attributed: **0.998**.
- Coverage: **0.9999**.

| Family | Technique | Test samples | Recall | Accuracy when attributed |
|---|---|---:|---:|---:|
| DDoS | T1498 | 25,433 | 0.9998 | 0.9998 |
| DoS | T1499 | 37,200 | 0.998 | 0.9981 |
| Botnet | T1071 | 265 | 0.996 | 0.996 |
| Port scan | T1046 | 322 | 0.994 | 0.994 |
| Brute force | T1110 | 1,480 | 0.990 | 0.990 |
| Web attack | T1190 | 418 | 0.976 | 0.976 |
| Other — abstain class | Unattributed | 9 | 0.778 | — |

The `other` class is deliberately treated as an abstain category.

### Unattributed when uncertain

The attributor abstains rather than forcing an uncertain technique label.

A flow remains classified as suspicious but technique-unattributed when:

- Its predicted confidence is below the validation-selected threshold.
- It belongs to the `other` category, which includes rare Infiltration and Heartbleed shapes.

The console displays unattributed detections separately in the ATT&CK coverage panel.

Attribution metrics are measured on CIC-IDS-2017 shapes and depend on Stage-1 coverage. They do not imply that every attack family can be reliably detected by the primary classifier.

Full attribution metadata is stored in:

```text
models/secids_attributor_meta.json
models/confusion_attributor.png
```

---

## Technology Stack

The following technologies reflect the project's runtime dependencies and actual implementation.

| Layer | Technology | Purpose |
|---|---|---|
| Backend | Python 3.10+ | Application and detection pipeline |
| Web framework | Flask 3.1 | HTTP application and routes |
| Real-time communication | Flask-SocketIO 5.6 | WebSocket-based dashboard updates |
| Machine learning | Scikit-learn 1.9 | Gradient-boosted detection and attribution models |
| Model serialization | Joblib | Loading trained models |
| Packet capture | Scapy 2.7 | Live sniffing and PCAP replay |
| AI services | Groq API | Triage, operator chat, and incident reports |
| Optional local AI | Ollama | Local edge-alert summaries |
| Retrieval | BM25 | Incident-history retrieval |
| Database | SQLite | Telemetry, detections, and user records |
| Database concurrency | WAL mode | Supports dashboard reads alongside ingestion |
| IP enrichment | Requests, cachetools | Geolocation and reputation lookups with TTL caching |
| Frontend | Vanilla JavaScript and CSS | Dashboard interface |
| Charts | Vendored Chart.js | Traffic and host-health charts |
| Real-time client | Vendored Socket.IO client | Live updates |
| Container runtime | Docker and Docker Compose | Containerized demo and deployment |
| Production container server | Gunicorn and gevent | WSGI and WebSocket serving |

### Runtime model details

The shipped inference path uses scikit-learn gradient-boosted models.

TensorFlow is not a runtime requirement for the shipped detector. It appears only in `requirements-train.txt` and is imported lazily for the Conv1D baseline.

PyTorch is not used in this project.

The Groq API uses `llama-3.3-70b-versatile` for triage, chat, and reports by default. Each feature can be configured independently.

Ollama is optional and separate: it powers only the local `notify_ai()` edge-alert summary and defaults to `llama3.2`.

---

## Installation

### Prerequisites

- Python 3.10 or later.
- Git.
- Npcap on Windows when using live packet capture.
- Administrator privileges or appropriate packet-capture permissions for live sniffing.
- Optional: Groq API key.
- Optional: AbuseIPDB API key.
- Optional: Ollama for local edge-alert summaries.

### Clone the repository

```bash
git clone https://github.com/Zaidzyy/SecOps-AI.git
cd SecOps-AI
```

The repository URL above is the existing upstream URL; the project-facing README name is ThreatVision-AI.

### Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Linux/macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

### Install runtime dependencies

```bash
pip install -r requirements.txt
```

For model retraining, Conv1D baseline execution, and the test suite, install the additional training dependencies:

```bash
pip install -r requirements.txt -r requirements-train.txt
```

TensorFlow is not required for normal runtime inference.

### Configure environment variables

Create a `.env` file in the project root:

```env
SECOPS_SECRET_KEY=paste_a_long_random_hex_string_here
GROQ_API_KEY=your_groq_api_key_here
SECOPS_ABUSEIPDB_KEY=your_abuseipdb_key_here
```

Generate a signing key:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

`SECOPS_SECRET_KEY` is required. The application refuses to start without it.

The Groq and AbuseIPDB keys are optional:

- Without Groq, detection, attribution, and enrichment continue to work. AI triage, chat, and reports are unavailable.
- Without an AbuseIPDB key, the application uses the keyless blocklist.de reputation path.

### Run the application

On Windows, use an Administrator PowerShell session when live packet capture requires elevated privileges.

```bash
python app_groq.py
```

Open:

```text
http://127.0.0.1:5000
```

Application routes:

| Route | Purpose |
|---|---|
| `/` | Public landing page |
| `/register` | Operator registration |
| `/login` | Operator login |
| `/console` | Protected SOC dashboard |

The console, data endpoints, and WebSocket require an authenticated session.

---

## Docker Deployment

Docker Compose provides a convenient way to run the console without configuring host-level packet capture.

### Start the application

```bash
docker compose up
```

Open:

```text
http://localhost:5000
```

Navigate to `/console`, register an operator account, and log in.

### Demo data seeding

On first boot, the application replays two captures through the actual detection pipeline. Demo seeding is enabled by default using:

```text
SECOPS_SEED_DEMO=1
```

The two captures are:

| Capture | Purpose |
|---|---|
| `samples/demo-public-ips.pcap` | Benign traffic across approximately 14 countries, providing geographical context and a benign baseline. |
| `samples/dos-volumetric.pcap` | In-scope volumetric attack traffic for the detection feed and ATT&CK coverage. |

The seeded dashboard includes approximately **44 suspicious detections** with technique labels such as T1046, T1498, and T1499.

### Container design

The container deliberately uses replay-only packet capture.

- It does not run with `--privileged`.
- It does not use host networking.
- It runs as a non-root user, `secops` (UID 10001).
- Live NIC sniffing remains a host/bare-metal feature.

The container uses Gunicorn with a gevent worker and WebSocket support rather than the Werkzeug development server.

SQLite data is stored in the `secops-data` Docker volume, so users, detections, and telemetry survive container recreation.

The container runs one worker per instance because Socket.IO requires sticky sessions.

### Demo-only secret warning

If `SECOPS_SECRET_KEY` is unset, Compose falls back to a demo-only key that is publicly visible in `docker-compose.yml`.

This is acceptable only for a local demonstration. It must not be used for a deployment reachable by other users.

### Optional Ollama edge alerts

The default Docker Compose startup does not require Ollama.

To enable the optional edge-alert profile:

```bash
docker compose --profile edge-alerts up -d
```

Pull the local model:

```bash
docker compose exec ollama ollama pull llama3.2
```

The application automatically targets the `ollama` Compose service. The model can be changed using `SECOPS_OLLAMA_MODEL`.

---

## Configuration

### Environment variables

| Variable | Purpose |
|---|---|
| `SECOPS_SECRET_KEY` | Required session-cookie signing key. |
| `GROQ_API_KEY` | Optional Groq API key for AI features. |
| `SECOPS_ABUSEIPDB_KEY` | Optional AbuseIPDB API key. |
| `SECOPS_HOST` | Application host; defaults to `127.0.0.1`. |
| `SECOPS_PORT` | Application port; defaults to `5000`. |
| `SECOPS_ALLOWED_ORIGINS` | Allowed Socket.IO origins. |
| `SECOPS_DEBUG` | Flask debug mode; defaults to `0`. |
| `SECOPS_COOKIE_SECURE` | Enables Secure cookies when set to `1` behind HTTPS. |
| `SECOPS_ALERT_WEBHOOK` | Optional outbound alert webhook. |
| `SECOPS_OLLAMA_URL` | Optional Ollama service URL. |
| `SECOPS_OLLAMA_MODEL` | Optional local edge-alert model. |
| `SECOPS_TRIAGE_MODEL` | Overrides the triage model. |
| `SECOPS_CHAT_MODEL` | Overrides the chat model. |
| `SECOPS_REPORT_MODEL` | Overrides the incident-report model. |

### Dependency and model compatibility

Runtime dependencies are pinned to the environment used to serialize the shipped model.

In particular, `numpy`, `scikit-learn`, and `joblib` versions must remain compatible with the model artifact. Incompatible versions can cause model-loading errors such as:

```text
PCG64 is not a known BitGenerator module
```

### Retired HF_TOKEN

`HF_TOKEN` is no longer required. It was previously used to download the borrowed `SecIDS-CNN.h5` model, which is no longer part of the inference path.

---

## IP Reputation Enrichment

ThreatVision-AI enriches public source IP addresses with third-party reputation data. Lookups are performed through TTL caches in `enrichment.py`.

### Supported sources

| Provider | Authentication | Information |
|---|---|---|
| AbuseIPDB | API key required | Abuse confidence score, report count, usage type, and ISP |
| blocklist.de | No API key required | Keyless fallback reputation lookup |

### AbuseIPDB

When `SECOPS_ABUSEIPDB_KEY` is configured, the application uses the AbuseIPDB `/api/v2/check` endpoint.

The returned abuse confidence score and report count are stored separately from the ML detector's verdict.

Relevant fields include:

```text
abuse_score
rep_reports
rep_source
```

The score is displayed in the detection feed and made available to the triage agent's `ip_reputation` tool.

Scores at or above 50 also set the existing `blacklisted` boolean according to `config.ABUSE_SCORE_FLAG_THRESHOLD`.

### Caching and rate limits

AbuseIPDB's free tier allows 1,000 checks per day, resetting at 00:00 UTC.

ThreatVision-AI uses a 15-minute reputation cache and single-flight lookup behavior to avoid repeatedly querying the same IP address.

- One lookup is made per unique public IP during the cache window.
- A 429 response falls back to blocklist.de for that lookup.
- If all providers fail, the reputation is marked unknown.
- Failed lookups are cached so an unavailable upstream is not retried for every packet.

### Reputation is not the ML verdict

Third-party reputation is a separate signal from the classifier's `cnn_verdict`.

A high reputation score does not independently make a flow suspicious, and a clean reputation result does not prove that a flow is benign.

The interface distinguishes the two signals, and the AI triage layer is informed of their separate meanings.

---

## Data Model and API

ThreatVision-AI stores captured network information in two primary tables.

| Table | Purpose | Contents |
|---|---|---|
| `telemetry` | What the system observed | One row per enriched packet, including IP, country, coordinates, summary, and reputation. |
| `detections` | What the classifier identified | One row per classified flow, including five-tuple, verdict, confidence, geolocation, and flow features. |

Previously, packet telemetry and flow detections were stored in a shared `network_requests` table with a `type` column.

The migration in `migrations.py` separates these records automatically and idempotently. The original table is archived as `network_requests_legacy` rather than dropped.

### Read API

| Endpoint | Description |
|---|---|
| `GET /detections?page=&page_size=&verdict=` | Paginated detection feed, newest first. |
| `GET /threat-map` | Aggregated map points with coordinates, country, count, and worst verdict. |
| `GET /stats` | Live counters, including packets/sec, unique IPs, drops, suspicious count, and pipeline health. |
| `GET /telemetry?page=&page_size=` | Paginated per-packet telemetry. |
| `GET /attack-coverage` | Observed ATT&CK techniques and unattributed count. |
| `GET /pipeline-stats` | Per-shard queue depth, drops, and ignored-packet counters. |
| `POST /chat` | BM25-based operator chat with citations. |
| `POST /triage/<id>` | On-demand AI triage for a detection. |
| `POST /report/<id>` | Generate or retrieve a cached incident report. |
| `GET /report/<id>.md` | Download a cached Markdown report. |
| `GET /report/<id>/view` | View the print-optimized HTML report. |

---

## Testing and Validation

ThreatVision-AI includes automated tests for its detection pipeline, model-serving behavior, API, authentication, and AI grounding requirements.

Run the suite:

```bash
pytest -q
```

The project includes **265 tests**. Tests do not require live API credentials or a configured `.env` file.

### Test coverage

The test suite covers:

- Packet ingestion and pipeline ordering.
- Flow aggregation and feature alignment.
- Model-serving fidelity against a committed dataset fixture.
- Detection and attribution behavior.
- Authentication and protected routes.
- WebSocket authentication.
- AI citation-grounding rules.
- Demo export privacy restrictions.
- Dashboard asset locality.
- API behavior and reporting.

### Model validation

The committed 452-row fixture verifies that the live feature extraction and model-serving path reproduces the offline model's predictions and probabilities.

### Pipeline validation

The benchmark script measures synchronous and staged processing using simulated lookup latency. Its results are documented separately from live-network performance claims.

---

## Security Considerations

ThreatVision-AI implements application-level authentication and several security controls, but it is a demo and portfolio project rather than a production-hardened, multi-tenant security platform.

### Implemented controls

**Authentication and password handling**

- Multi-user registration, login, and logout.
- Passwords stored as salted hashes using `werkzeug.security.generate_password_hash`.
- Plaintext passwords are not stored in the database.
- Self-service password change through `/change-password`.
- Current password verification before a password change.
- New passwords are validated and re-hashed.
- Successful password changes re-issue the session, invalidating the previous CSRF token.

**Default-deny route protection**

- Authentication pages are publicly accessible.
- Other routes require an authenticated session.
- Anonymous browser requests are redirected to login.
- API requests receive a `401` response.
- Socket.IO connections are also checked for an authenticated session.

**Session and request protections**

- Session cookies use `HttpOnly` and `SameSite=Lax`.
- Secure cookies can be enabled with `SECOPS_COOKIE_SECURE=1` behind HTTPS.
- A signing key is required through `SECOPS_SECRET_KEY`.
- State-changing forms use per-session CSRF tokens.
- CSRF comparisons use constant-time comparison.
- Login throttling limits failed attempts to five per IP in five minutes.
- Socket.IO origins are restricted to the configured application origin.
- Flask debug mode is disabled by default.

### Known security limitations

The application does not claim to provide:

- Built-in TLS termination.
- A secrets manager.
- Multi-process persistent rate limiting.
- A production-ready distributed session or deployment architecture.
- A production-grade multi-tenant security boundary.

The bare-metal execution path uses Werkzeug/eventlet for local development. The Docker container uses Gunicorn with a gevent WebSocket worker.

The login throttle is in-memory and per-process. A deployment involving multiple processes would require persistent or shared rate-limiting state.

Use a TLS-terminating reverse proxy and appropriate secrets management before exposing a deployment to other users.

---

## Project Scope and Limitations

ThreatVision-AI is intentionally focused on network-flow-based detection. Its model uses six flow volume and shape features rather than packet payload or HTTP content inspection.

### Supported scope

- Live network sniffing on the host.
- PCAP replay through the live processing path.
- Bidirectional flow aggregation.
- Volumetric DoS and DDoS detection.
- Rate-based brute-force and PortScan detection.
- Two-stage attack-family attribution.
- Curated MITRE ATT&CK mapping.
- Public-IP geolocation and reputation enrichment.
- Real-time SOC dashboard.
- Grounded AI triage, chat, and incident reports.
- Optional outbound webhook alerting.

### Not implemented or not claimed

- Reliable content-based XSS or SQL injection detection.
- Reliable infiltration detection.
- General-purpose botnet or command-and-control detection.
- Payload inspection or HTTP content analysis.
- Mass network scanning.
- Port scanning as an automated scanning feature.
- Subdomain enumeration.
- Credential brute forcing.
- Automatic exploitation.
- WAF bypass.
- Stored XSS exploitation.
- DOM XSS execution.
- SSRF exploitation.
- XXE exploitation.
- Command injection exploitation.
- CVE matching.
- Full browser automation.

The detector's measured coverage should be interpreted using the per-class results in [Threat Detection Engine](#threat-detection-engine), not headline F1 alone.

### Ethical use

Use ThreatVision-AI only on networks and systems you own or are explicitly authorized to monitor.

Use local test environments and authorized captures when validating detection behavior. Do not use the platform to monitor networks without permission.

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for more information.

---

## Developer

**Aliza Malik**
