# DIOSINT

Asynchronous passive OSINT reconnaissance and correlation framework written in Python (`httpx`, `rich`, `NetworkX`, `SQLite`, `FastAPI`).

![DIOSINT Overview](assets/diosint_v3_showcase.jpg)

---

## Features

- **Username Recon:** Asynchronous lookup across 40+ platforms defined in `rules/platforms.yaml`, with GitHub profile and public commit email extraction.
- **Subdomain & DNS Discovery:** Passive enumeration aggregating `crt.sh`, HackerTarget, AlienVault OTX, and Wayback Machine CDX, combined with DoH DNS record queries (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`) and passive CNAME takeover signal checks.
- **RDAP / WHOIS:** Passive domain and IP registration lookup via `rdap.org` (registrar, domain age, newly registered domain warning, nameservers, DNSSEC status, IP CIDR ranges).
- **Web Recon:** 55+ technology signatures loaded from `rules/signatures.yaml`, SSL/TLS inspection, SPF/DMARC/MX checks, security header grading, `robots.txt` / `sitemap.xml` / `security.txt` parsing, and passive `.map` source map checks.
- **IP & Network Intel:** HTTPS geolocation (`ipwho.is` with `ip-api.com` fallback), ASN, ISP, PTR reverse DNS, proxy/hosting detection, and RDAP network prefix lookup.
- **Email & Phone OSINT:** RFC 5322 validation, DoH MX lookup, HaveIBeenPwned breach check, 12-service account existence checks; E.164 phone parsing across 120+ country codes with line-type and carrier prefix hints.
- **Media & Document Forensics:** Image EXIF/GPS extraction (JPEG, PNG, TIFF, WEBP) and document metadata extraction (PDF, DOCX, XLSX) with file-size, path-traversal, XXE, and ZIP-bomb guards.
- **Tor / Dark Web & GEOINT:** Passive `.onion` search via Ahmia.fi and reverse geocoding via OpenStreetMap Nominatim.
- **SQLite Storage & Change Tracking (`--diff`):** Saves every scan (`scans`, `entities`, `findings`, `edges`) to `data/diosint.db`. Compares runs to report added, removed, and changed records (new subdomains, SSL cert updates, IP changes), with optional `--diff-out` files and Discord/Slack/Telegram webhooks.
- **Confidence Scoring & Chained Pivoting (`--pivot`):** Labels findings and edges as `HIGH`, `MEDIUM`, or `LOW` with numeric scores. `--pivot` automatically feeds extracted emails, IPs, domains, and GPS coordinates into relevant modules with depth and loop limits.
- **Caching & Request Resilience:** Local SQLite TTL cache (default 24h, configurable via `--cache-ttl` / `--no-cache`), per-domain rate limits, `asyncio.Semaphore` concurrency, exponential backoff with jitter, User-Agent rotation, and Tor/proxy support.
- **Exports & Reporting:** Generates filterable, print-ready HTML reports, JSON, CSV, interactive `pyvis` HTML graphs, **STIX 2.1**, **MISP JSON**, and **GraphML** (Gephi/Neo4j).
- **Local Web UI (`diosint web`):** FastAPI dashboard on `127.0.0.1:8080` for browsing scan history, inspecting the pan/zoom correlation graph, diffing scans, launching scans, and downloading exports.
- **Authorized Active Recon (`diosint active`):** Opt-in live HTTP/HTTPS probing, rate-limited common TCP port/banner checks, deep TLS/SAN inspection, and wildcard DNS detection. Disabled by default and gated behind explicit legal authorization confirmation (`--authorized` or UI/console confirmation); contains no exploits or brute-forcing.

---

## Terminal Console

![DIOSINT Terminal Interface](assets/terminal.png)

```bash
python terminal_app.py
# or on Windows: double-click diosint.bat
```

---

## Installation

```bash
git clone https://github.com/kayradivrik/DIOSINT.git
cd DIOSINT

python -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

pip install -r requirements.txt
pip install --no-deps -e .    # enables the `diosint` CLI command
```

### Docker

```bash
docker build -t diosint .
docker run -it -p 8080:8080 -v $(pwd)/data:/app/data -v $(pwd)/reports:/app/reports diosint
```

---

## Configuration (Optional)

Copy `.env.example` to `.env` if you want to configure API keys, cache settings, Tor proxying, or diff webhooks:

```bash
cp .env.example .env          # Windows: copy .env.example .env
```

```ini
SHODAN_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here
HIBP_API_KEY=your_key_here
GITHUB_TOKEN=
OTX_API_KEY=

DIOSINT_DB_PATH=data/diosint.db
CACHE_ENABLED=true
CACHE_TTL=86400
USE_TOR=false

WEBHOOK_DISCORD_URL=
WEBHOOK_SLACK_URL=
WEBHOOK_TELEGRAM_TOKEN=
WEBHOOK_TELEGRAM_CHAT_ID=
```

---

## CLI Usage

```bash
# Run all passive modules matching a target (domain, IP, email, username, or file)
diosint recon -t example.com --diff --export stix,misp,graphml

# Passive subdomain discovery + diff + webhook notification
diosint subdomains -t example.com --diff --diff-out --webhook https://discord.com/api/webhooks/...

# Passive RDAP / WHOIS lookup
diosint rdap -t example.com

# Username search with chained pivoting and cache bypass
diosint username -t johndoe --pivot --max-depth 2 --no-cache

# Web tech, SSL/TLS, security.txt, and .map inspection
diosint scrape -t https://example.com --cache-ttl 3600

# Image EXIF or PDF/DOCX/XLSX metadata forensics
diosint exif --file document.pdf --pivot --export stix

# Email, IP, and phone lookups
diosint email -t user@example.com
diosint ip -t 1.1.1.1 --shodan
diosint phone -t +905321234567

# Scan a list of targets from a file into a single correlated session
diosint batch --targets-file targets.txt --module auto --export graphml

# Authorized active recon (live HTTP probe, common TCP ports/banners, TLS SAN, wildcard DNS)
diosint active -t example.com --authorized --diff

# Raw JSON output for piping into jq or scripts
diosint --raw-json phone -t +905321234567
```

### History, Diff, Exports & Diagnostics

```bash
diosint history --target example.com
diosint diff --target example.com
diosint export --scan-id <scan_id> --format stix,misp,graphml
diosint map --scan-id <scan_id> --format all
diosint plugins
diosint cache --purge
diosint doctor
```

### Local Web Dashboard

```bash
diosint web --host 127.0.0.1 --port 8080
```

Reports and exports are written to `reports/`, persistent scans to `data/diosint.db`, and logs to `logs/diosint.log`.

---

## Rules & Plugins

You can extend DIOSINT without editing core code:

- **Platforms:** add entries to `rules/platforms.yaml` (or create `rules/*_platforms.yaml`).
- **Web & CNAME signatures:** edit `rules/signatures.yaml`.
- **Custom plugins:** drop a `.py` file into `plugins/` defining `PLUGIN_META` and `run(target, **kwargs)` (see `plugins/dns_security_audit.py` for an example).

---

## Architecture & Testing

See [ARCHITECTURE.md](ARCHITECTURE.md) for the module map and data flow.

Run the offline/mock test suite:

```bash
python -m pytest -v
```

---

## Legal Disclaimer / Kullanim Sozlesmesi

> **"Bu araç yalnızca yasal güvenlik testleri, sızma testi izin belgeli sistemler ve eğitim amaçlı geliştirilmiştir. İzinsiz hedeflere karşı kullanımında tüm yasal sorumluluk kullanıcıya aittir."**

This tool is built for educational purposes, authorized security auditing, and passive OSINT research only. Do not use it against systems without explicit permission. See [DISCLAIMER.md](DISCLAIMER.md) for full terms.

## License

[MIT](LICENSE) © 2026 Kayra Divrik
