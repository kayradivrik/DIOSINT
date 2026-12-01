# DIOSINT

[![CI](https://github.com/kayradivrik/DIOSINT/actions/workflows/test.yml/badge.svg)](https://github.com/kayradivrik/DIOSINT/actions/workflows/test.yml)

Asynchronous passive OSINT reconnaissance, entity correlation, and Evidence Ledger framework written in Python (`httpx`, `rich`, `NetworkX`, `SQLite`, `FastAPI`). Supports both **Turkish** and **English** (`--lang tr|en` and interactive startup language selection).

![DIOSINT Overview](assets/diosint_v3_showcase.jpg)

---

## Quick Offline Demo (No API Keys or Target Required)

Evaluate the full workflow offline using RFC 2606 (`acme-demo.example`) sample data — populates scan history, `--diff` comparison, Evidence Ledger records, interactive graph data, Executive HTML, STIX 2.1, MISP, and GraphML exports:

```bash
python main.py demo
python main.py web   # inspect the demo graph, clickable edge evidence, and diff in your browser
```

---

## Features

- **Evidence Ledger (Auditable Provenance):** Every entity, finding, and correlation edge stores its source, collection method, UTC timestamp, raw evidence payload (e.g., exact DoH SPF/DMARC DNS TXT answer or TLS X.509 certificate data), and confidence rationale. Click any node **or edge** in DIOSINT Studio to inspect its proof.
- **Cyber Security Mode (`diosint case`):** Guided step-by-step investigation wizard — enter any known indicators (usernames, emails, domains, IPs, phones, coordinates, evidence files) and press `Enter` to skip unknown fields. Runs matching passive modules, chains `--pivot` lookups, highlights cross-seed correlations, and produces a unified dossier.
- **Fail-Closed Anonymous / OPSEC Mode (`--anon`):** Routes all traffic through Tor `socks5h://` (remote DNS over Tor to prevent ISP DNS leaks), blocks direct local DNS calls and active TCP sockets, strips tracking headers (`Referer`, `DNT`, `X-Forwarded-For`), randomizes `User-Agent`/`Accept-Language`, and disables disk cache/logs. If Tor is unreachable, it **fails closed** instead of leaking your real IP.
- **Bilingual UI (TR / EN):** Interactive language selector on console startup, `--lang tr|en` in CLI, and live TR/EN toggle in DIOSINT Studio.
- **Username Recon:** Asynchronous lookup across 40+ platforms defined in `rules/platforms.yaml`, with GitHub profile and public commit email extraction.
- **Subdomain & DNS Discovery:** Passive enumeration aggregating `crt.sh`, HackerTarget, AlienVault OTX, and Wayback Machine CDX, combined with DoH DNS record queries (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`) and passive CNAME takeover signal checks.
- **RDAP / WHOIS:** Passive domain and IP registration lookup via `rdap.org` (registrar, domain age, newly registered domain warning, nameservers, DNSSEC status, IP CIDR ranges).
- **Web Recon:** 55+ technology signatures loaded from `rules/signatures.yaml`, SSL/TLS inspection, SPF/DMARC/MX checks, security header grading, `robots.txt` / `sitemap.xml` / `security.txt` parsing, and passive `.map` source map checks.
- **IP, Email, Phone, Forensics, Dark Web & GEOINT:** HTTPS geolocation (`ipwho.is` + `ip-api.com` fallback + RDAP CIDR); RFC 5322/MX/HIBP/12-service email checks; 120+ country E.164 phone parsing; Image EXIF/GPS & PDF/DOCX/XLSX metadata forensics (size/traversal/XXE/ZIP-bomb guarded); Ahmia `.onion` search; Nominatim reverse geocoding.
- **SQLite WAL Storage & Change Tracking (`--diff`):** Saves every scan (`scans`, `entities`, `findings`, `edges` + `evidence_json`) to `data/diosint.db`. Compares runs to report added, removed, and changed records with optional `--diff-out` files and Discord/Slack/Telegram webhooks.
- **Exports & Local Web UI (`diosint web`):** Filterable print-ready Executive HTML reports (with Evidence Ledger), JSON, CSV, `pyvis` HTML, **STIX 2.1**, **MISP JSON**, **GraphML**, and a local FastAPI workbench on `127.0.0.1:8080`.
- **Authorized Active Recon (`diosint active`):** Opt-in live HTTP/HTTPS probing, rate-limited common TCP port/banner checks, deep TLS/SAN inspection, and wildcard DNS detection — disabled by default, gated behind mandatory legal warning & `--authorized` confirmation (blocked automatically in `--anon` mode).

---

## Terminal Console

![DIOSINT Terminal Interface](assets/terminal.png)

```bash
python terminal_app.py
# Windows shortcut: double-click diosint.bat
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

### Build Standalone Windows `.exe` (Optional)

```bash
pip install pyinstaller
python scripts/build_exe.py
# Outputs: dist/DIOSINT-Console.exe and dist/DIOSINT-CLI.exe
```

### Docker

```bash
docker build -t diosint .
docker run -it -p 8080:8080 -v $(pwd)/data:/app/data -v $(pwd)/reports:/app/reports diosint
```

---

## CLI Usage

```bash
# Instant 100% offline demo (history, diff, Evidence Ledger, STIX/MISP/GraphML)
diosint demo

# Cyber Security Mode guided case wizard (TR / EN)
diosint --lang en case

# Fail-closed Anonymous Mode over Tor socks5h://
diosint anon --verify-exit
diosint --anon subdomains -t example.com

# Full target recon, RDAP, subdomains, web, forensics, batch
diosint recon -t example.com --diff --export stix,misp,graphml
diosint subdomains -t example.com --diff --diff-out --webhook https://discord.com/api/webhooks/...
diosint rdap -t example.com
diosint username -t johndoe --pivot --max-depth 2 --no-cache
diosint scrape -t https://example.com --cache-ttl 3600
diosint exif --file document.pdf --pivot --export stix
diosint batch --targets-file targets.txt --module auto --export graphml

# Authorized active recon (explicit permission required)
diosint active -t example.com --authorized --diff

# Studio Web UI, history, diff, exports, doctor, pipe-friendly JSON
diosint web --host 127.0.0.1 --port 8080
diosint history --target example.com
diosint diff --target example.com
diosint doctor
diosint --raw-json phone -t +905321234567
```

---

## Rules & Plugins

- **Platforms:** `rules/platforms.yaml` (or `rules/*_platforms.yaml`)
- **Web & CNAME signatures:** `rules/signatures.yaml`
- **Custom plugins:** drop a `.py` file into `plugins/` exporting `PLUGIN_META` and `run(target, **kwargs)` (see `plugins/dns_security_audit.py`).

---

## Testing & CI Coverage

GitHub Actions (`.github/workflows/test.yml`) runs bytecode compilation and the full offline/mock `pytest` suite across Python `3.10`, `3.11`, and `3.12`.

```bash
python -m pytest -v
```

| Test Suite | Covered Modules | Verified Failure & Edge-Case Scenarios |
| :--- | :--- | :--- |
| `tests/test_database_and_diff.py` | `core/database.py`, `core/diff_engine.py`, `core/normalizer.py` | SQLite CRUD, added/removed/changed SSL certs, IP shifts, subdomains, security header changes |
| `tests/test_confidence_and_graph.py` | `core/confidence.py`, `modules/network_mapper.py` | `HIGH`/`MEDIUM`/`LOW` tiers, multi-source corroboration boost, GraphML round-trip |
| `tests/test_pivot.py` | `core/pivot_engine.py` | Multi-hop chaining, circular loop prevention, `max_depth` limit, free-email filtering, subtask crash resilience |
| `tests/test_cache_and_http.py` | `utils/cache_manager.py`, `utils/http_client.py` | TTL hit/expiry, `--no-cache`, HTTP `429` retry + `Retry-After` backoff, `ConnectError` partial failure, UA rotation |
| `tests/test_exporters.py` | `utils/exporters.py` | STIX 2.1 bundle & SRO relationships, MISP Event/Attributes/Tags, Gephi/Neo4j GraphML |
| `tests/test_modules_parsers.py` | `subdomain_recon`, `metadata_extractor`, `scraper`, `username_lookup`, `plugin_manager` | 4-source dedup & dangling CNAME signals, EXIF/PDF/DOCX/XLSX parsing, path traversal/size/corrupt-ZIP guards, `.map` discovery, partial platform failures |
| `tests/test_v4_features.py` | `rdap_lookup`, `phone_lookup`, `ip_lookup`, `batch_engine`, `output_handler`, `webhooks`, `doctor`, `active_recon` | Newly registered domain signal, 120+ E.164 codes, HTTPS Geo + RDAP CIDR, HTML XSS escaping, Discord/Slack webhooks, mandatory active-recon auth gate |
| `tests/test_studio_web.py` | `web/studio_app.py` | Studio SPA, `/api/health`, `/api/scans`, `/api/diff`, `/api/demo`, graph node/edge evidence, STIX/MISP/GraphML/HTML downloads, `HTTP 403` on unauthorized active scan |
| `tests/test_stability.py` | `http_client`, `database`, `proxy_manager`, `username_lookup`, `studio_app` | Sequential `asyncio.run()` event-loop reuse, 6-thread SQLite WAL concurrency, invalid proxy fallback, special-char username escaping, occupied-port auto-fallback |
| `tests/test_v42_features.py` | `utils/opsec.py`, `utils/i18n.py`, `core/case_wizard.py`, `core/demo_engine.py`, Evidence Ledger | Fail-closed Tor block (never leaks direct IP), active-recon lockout in anon mode, Evidence Ledger DB persistence + HTML rendering, Cyber Case cross-seed correlation, offline `diosint demo`, TR/EN switching |
| `tests/test_security_modules.py` | `waf_detector`, `tech_fingerprint`, `takeover_check`, `cve_intel`, `asn_bgp`, `file_forensics`, `token_audit` | WAF/CDN signature matching, Wappalyzer-lite stack/version extraction, dangling CNAME cloud fingerprints, CVE banner parsing, offline DFIR hash/magic/entropy/IOC extraction, JWT (`alg: none`, expired, `jku`) & Cookie (`HttpOnly`/`Secure`/`SameSite`) auditing |

---

## Legal Disclaimer / Yasal Uyarı ve Kullanım Sözleşmesi

> **[TR] Bağlayıcı Yasal Uyarı:** Bu yazılımı (**DIOSINT**) indirerek, klonlayarak veya çalıştırarak yalnızca **kendi mülkiyetinizdeki sistemlerde** veya **yazılı, imzalı ve kapsamı belirlenmiş resmi izin belgesi (RoE)** bulunan hedeflerde kullanacağınızı kabul etmiş sayılırsınız. İzinsiz tarama, kişisel verilerin hukuka aykırı toplanması/ifşası (doxxing/stalking) ve **TCK 135–138, TCK 243–245, 6698 sayılı KVKK, 5651 sayılı Kanun** ile uluslararası bilişim mevzuatına aykırı her türlü kullanım kesinlikle yasaktır. Yazılım **MIT Lisansı** kapsamında **"OLDUĞU GİBİ" (AS IS)** sunulur; üçüncü kişilerin hukuka aykırı veya hatalı kullanımından doğacak her türlü cezai, idari ve hukuki sorumluluk **münhasıran kullanıcıya aittir**. Geliştirici (**Kayra Divrik**) hiçbir doğrudan veya dolaylı zarardan sorumlu tutulamaz.
>
> **[EN] Binding Legal Notice:** By downloading, cloning, or running **DIOSINT**, you agree to use it strictly for **lawful security auditing, academic research, and targets you own or have prior written authorization to test**. Unauthorized scanning, doxxing, stalking, or violations of **CFAA, GDPR, CCPA, Computer Misuse Act, TCK 135–138 / 243–245, or KVKK** are strictly prohibited. Provided **"AS IS"** with zero warranty; the author (**Kayra Divrik**) assumes **zero liability** for any misuse or damages, and the user bears 100% sole legal responsibility.

Tam sözleşme ve tazmin (indemnification) maddeleri için: [DISCLAIMER.md](DISCLAIMER.md)

## License

[MIT](LICENSE) © 2026 Kayra Divrik
