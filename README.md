<div align="center">

<img src="assets/diosint_v3_showcase.jpg" alt="DIOSINT v4.0 — OSINT Correlation & Intelligence Engine" width="100%" />

<br />

# DIOSINT `v4.0`

**Enterprise-Grade Passive OSINT Analysis, Entity Correlation, Change-Tracking & Studio Dashboard Framework**

<p>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/Python-3.10%2B-38bdf8?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+" /></a>
  <img src="https://img.shields.io/badge/Studio-FastAPI%20Web%20UI-f59e0b?style=for-the-badge&logo=fastapi&logoColor=white" alt="DIOSINT Studio" />
  <img src="https://img.shields.io/badge/Exports-STIX%202.1%20%7C%20MISP%20%7C%20GraphML-9333ea?style=for-the-badge" alt="STIX 2.1 | MISP | GraphML" />
  <img src="https://img.shields.io/badge/Engine-Async%20httpx%20%2B%20SQLite-d946ef?style=for-the-badge" alt="Async httpx + SQLite" />
  <img src="https://img.shields.io/badge/Tests-Offline%20Mock%20CI%20Passing-10b981?style=for-the-badge&logo=pytest&logoColor=white" alt="Tests Passing" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge" alt="MIT License" /></a>
</p>

<p>
  <a href="#-interactive-console">Console</a> •
  <a href="#-diosint-studio-web-dashboard">Web Studio</a> •
  <a href="#-key-capabilities">Capabilities</a> •
  <a href="#-correlation-architecture">Architecture</a> •
  <a href="#-installation">Installation</a> •
  <a href="#-cli-usage">CLI Recipes</a> •
  <a href="#-yaml-rules--plugin-system">Plugins</a> •
  <a href="#-legal-disclaimer">Disclaimer</a>
</p>

</div>

---

## ⚡ Why DIOSINT v4.0?

**DIOSINT** transforms passive open-source reconnaissance into a **persistent, confidence-scored, graph-correlated intelligence workstation**. Built on asynchronous `httpx`, `Rich`, `NetworkX`, `pyvis`, `SQLite`, and `FastAPI`, it tracks infrastructure changes over time (`--diff` + Discord/Slack/Telegram webhooks), chains cross-module discoveries automatically (`--pivot`), scans target lists in bulk (`--targets-file`), renders executive Print-to-PDF HTML reports, ships a local **DIOSINT Studio** web UI, and exports natively to SOC/CTI standards (**STIX 2.1**, **MISP**, **GraphML**).

---

## 🖥️ Interactive Console

Run the neon-styled, menu-driven **Rich** interactive console with 24 integrated workflows, live progress bars, Full Target Recon, diff tracking, and one-click Studio launch:

<div align="center">
  <img src="assets/terminal.png" alt="DIOSINT Terminal Interface" width="92%" />
</div>

```bash
diosint-console           # After `pip install -e .`
# or: python terminal_app.py  (Windows: double-click diosint.bat)
```

---

## 🌐 DIOSINT Studio (Web Dashboard)

Launch the built-in local dark-mode web workstation on `http://127.0.0.1:8080` with a single command:

```bash
diosint web --port 8080
# or: python main.py web
```

- **Searchable Scan History** backed by `data/diosint.db`
- **Interactive Entity Correlation Graph** directly in the browser — click any node to inspect confidence scores, sources, and attributes
- **Visual `--diff` Comparator** — compare any two scan sessions side-by-side (`+ ADDED`, `- REMOVED`, `~ CHANGED`)
- **One-Click CTI Downloads** — STIX 2.1, MISP JSON, GraphML, Executive HTML (PDF-ready), and Raw JSON
- **Launch New Scans** (`Full Target Recon`, `RDAP`, `Subdomains`, `Web Recon`, `--pivot`) directly from the UI

---

## 🚀 Key Capabilities

| Capability | Description |
| :--- | :--- |
| **🗄️ Persistent SQLite Store & `--diff`** | Persists every scan (`scan_id`), normalized `entities`, `findings`, and `edges` in `data/diosint.db`. Compares against prior scans to report **`added`**, **`removed`**, and **`changed`** records, with optional **`--diff-out`** standalone reports and **Discord / Slack / Telegram `--webhook`** alerts. |
| **🎯 Confidence Scoring & `--pivot`** | Standardized **`HIGH` / `MEDIUM` / `LOW`** confidence ratings with numeric scores and rationales. `--pivot` chains artifacts automatically (GitHub commit emails → `email`, resolved IPs → `ip`, EXIF/IP GPS → `geoint`, custom domains → `subdomains`) with depth & loop guardrails. |
| **🌐 DIOSINT Studio & Executive HTML** | Local FastAPI dark dashboard (`diosint web`) + redesigned **Executive HTML Reports** with KPI cards, confidence distribution bars, live table search/filtering, embedded diff summary, and clean **Print-to-PDF** CSS. |
| **📜 Passive RDAP / WHOIS & HTTPS IP** | API-keyless **RDAP** (`rdap.org`) for domain age, registrar, nameservers, DNSSEC, newly-registered phishing domain signals (<30 days), and IP CIDR/prefix allocations. **HTTPS-first** IP geolocation (`ipwho.is`) with automatic `ip-api.com` failover. |
| **📦 Batch Scanning & Full Target Recon** | Scan target lists concurrently via `diosint batch --targets-file targets.txt` or auto-investigate any target across all matching modules with `diosint recon -t <target>`, merging everything into one correlation graph. |
| **🛡️ Resilient HTTP, TTL Cache & Audit Logs** | Per-module/domain `asyncio.Semaphore` throttling, exponential backoff + jitter (`429`/`5xx`), UA rotation, `USE_TOR`/proxy, 24h SQLite TTL cache (`--no-cache`, `--cache-ttl`), live Rich progress bars, rotating `logs/diosint.log`, `--verbose`, and pipe-ready `--raw-json`. |
| **📡 CTI Exports & Deep Passive Modules** | **STIX 2.1**, **MISP**, **GraphML** (Gephi/Neo4j); 4-source Subdomain Recon + passive CNAME takeover signals; EXIF + PDF/DOCX/XLSX Forensics (size/traversal/ZIP-bomb guarded); 55+ YAML Web Tech signatures + `security.txt`/`.map` discovery; 120+ country E.164 Phone Lookup; `diosint doctor` diagnostics. |

---

## 🧠 Correlation Architecture

```mermaid
flowchart LR
    UI["CLI (diosint) • Console (terminal_app) • Studio (FastAPI Web)"] --> HTTP["Resilient HTTP Client\nSemaphore • Backoff+Jitter • Tor/Proxy"]
    HTTP <--> CACHE[("SQLite TTL Cache\n24h Default")]
    HTTP --> MODS["Passive OSINT Modules\nRDAP • Subdomains • Web/.map • Username • Email • HTTPS IP • Forensics • Phone"]
    RULES["YAML Rules & plugins/"] -.-> MODS
    MODS --> NORM["Normalizer & Confidence Engine\nHIGH / MEDIUM / LOW"]
    NORM --> ORCH["--pivot • Full Recon • Batch Correlator"]
    ORCH --> DB[("SQLite Store\nscans • entities • findings • edges")]
    DB --> DIFF["--diff Engine + Webhooks\nDiscord • Slack • Telegram"]
    DB --> EXPORT["CTI & Reports\nSTIX 2.1 • MISP • GraphML • Executive HTML/PDF"]
```

> Full technical breakdown: [ARCHITECTURE.md](ARCHITECTURE.md).

---

## 📦 Installation

### Editable Package Install (Recommended — unlocks global `diosint` command)

```bash
git clone https://github.com/kayradivrik/DIOSINT.git
cd DIOSINT

python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

pip install -r requirements.txt
pip install --no-deps -e .
```

### Docker

```bash
docker build -t diosint .
docker run -it -p 8080:8080 -v $(pwd)/data:/app/data -v $(pwd)/reports:/app/reports diosint
```

### Optional Configuration (`.env`)

```bash
cp .env.example .env          # Windows: copy .env.example .env
```

---

## 💻 CLI Usage

### Core Reconnaissance, `--diff`, `--pivot`, Webhooks & CTI Exports

```bash
# Full Target Recon (auto-detects domain/IP/email/username/file and runs all matching passive modules)
diosint recon -t example.com --diff --export stix,misp,graphml

# Passive RDAP / WHOIS (domain age, registrar, nameservers, phishing-age signal, IP CIDR)
diosint rdap -t example.com --diff

# Multi-source passive subdomains + DNS + CNAME takeover signals + Discord/Slack alert on change
diosint subdomains -t example.com --diff --diff-out --webhook https://discord.com/api/webhooks/...

# Batch scan a list of targets concurrently into a single correlated graph
diosint batch --targets-file targets.txt --module auto --concurrency 5 --export stix,graphml

# Username recon with live progress bar + automatic --pivot correlation
diosint username -t johndoe --pivot --max-depth 2 --no-cache

# Web tech (55+ signatures), SSL/TLS, security.txt & .map (source map) audit
diosint scrape -t https://example.com --diff --cache-ttl 3600

# Image (EXIF/GPS) or Document (PDF/DOCX/XLSX) forensics + GEOINT/Email pivot
diosint exif --file evidence.pdf --pivot --export stix

# Pipe-friendly pure JSON output (jq compatible) & system health diagnostics
diosint --raw-json phone -t +905321234567
diosint doctor
```

### Studio Dashboard, History, Exports & Cache

```bash
diosint web --host 127.0.0.1 --port 8080
diosint history --target example.com
diosint diff --target example.com --diff-out
diosint export --scan-id scan_2026... --format stix,misp,graphml
diosint map --scan-id scan_2026... --format all
diosint plugins
diosint cache --purge
```

---

## 🧩 YAML Rules & Plugin System

Extend DIOSINT without editing core code:

- **Platforms:** `rules/platforms.yaml` (or any `rules/*_platforms.yaml`)
- **Web Tech & Takeover Fingerprints:** `rules/signatures.yaml`
- **Custom Python Plugins:** Drop a `.py` file into `plugins/` with `PLUGIN_META` and `async def run(target, **kwargs)` — auto-discovered by `diosint plugins`.

---

## 🧪 Testing

The full offline/mock `pytest` suite covers SQLite persistence, `--diff`, confidence scoring, `--pivot` loop protection, TTL cache, HTTP retry/backoff, STIX 2.1 / MISP / GraphML exporters, RDAP, E.164 Phone, HTTPS IP failover, Batch/Full Recon, Webhooks, Executive HTML reports, DIOSINT Studio FastAPI endpoints, and CLI workflows:

```bash
python -m pytest -v
```

---

## ⚖️ Legal Disclaimer

> **"Bu araç yalnızca yasal güvenlik testleri, sızma testi izin belgeli sistemler ve eğitim amaçlı geliştirilmiştir. İzinsiz hedeflere karşı kullanımında tüm yasal sorumluluk kullanıcıya aittir."**

This software is developed strictly for educational purposes, authorized security auditing, and passive open-source intelligence research. Do not target any infrastructure without explicit prior authorization. See [DISCLAIMER.md](DISCLAIMER.md) for full terms.

---

<div align="center">

**[MIT License](LICENSE)** © 2026 **Kayra Divrik**

</div>
