# DIOSINT v4.0 — Teknik Mimari ve Modül Haritası

Bu doküman, DIOSINT v4.0 OSINT Analiz, Korelasyon ve Studio Çerçevesinin katmanlı mimarisini, yeni v4.0 bileşenlerini ve veri akışını açıklar.

## 1. Dizin ve Dosya Haritası

```text
DIOSINT/
├── pyproject.toml               # Global `diosint` ve `diosint-console` CLI kurulumu
├── main.py                      # Typer + Rich CLI (--raw-json, --verbose, --diff-out, --webhook, rdap, batch, recon, web, doctor)
├── terminal_app.py              # Neon Rich interaktif konsol ([1]-[24])
├── config.py                    # .env tabanlı merkezi ayarlar (v4.0, DB, cache, logs, Studio, webhooks)
├── Dockerfile & .dockerignore   # Veri/rapor/log volume'lu izole container imajı
│
├── web/                         # DIOSINT Studio Yerel Web Dashboard (FastAPI)
│   ├── studio_app.py            # REST API + HTML SPA + STIX/MISP/GraphML/HTML indirme + canlı tarama & diff
│   └── templates/studio.html    # Karanlık tema etkileşimli korelasyon grafiği ve diff arayüzü
│
├── core/                        # Çekirdek Veri, Korelasyon, Diff, Batch, Pivot, Doctor & Eklenti Katmanı
│   ├── models.py                # ConfidenceScore, Entity, Finding, Edge, ScanSession
│   ├── confidence.py            # HIGH / MEDIUM / LOW standart güven skoru değerlendirme motoru
│   ├── database.py              # SQLite kalıcı veri katmanı (scans, entities, findings, edges)
│   ├── normalizer.py            # Tüm modül çıktılarını (RDAP dahil) standart ScanSession yapısına çevirir
│   ├── diff_engine.py           # --diff karşılaştırma motoru (added / removed / changed)
│   ├── pivot_engine.py          # Döngü & derinlik korumalı --pivot zincirleme tarama motoru
│   ├── batch_engine.py          # --targets-file toplu tarama & Full Target Recon motoru
│   ├── doctor.py                # Sistem sağlık, bağımlılık, DB, kural, API ve Tor soket teşhisi
│   └── plugin_manager.py        # YAML kural yükleyici ve dinamik plugins/ keşif yöneticisi
│
├── utils/                       # Altyapı, Önbellek, Dayanıklı HTTP, Webhook, Log ve Dışa Aktarım
│   ├── http_client.py           # Merkezi httpx istemcisi (Semaphore, rate-limit, backoff+jitter, UA, Tor)
│   ├── cache_manager.py         # SQLite yerel TTL yanıt önbelleği (24 saat)
│   ├── exporters.py             # STIX 2.1 JSON, MISP Event JSON, Gephi/Neo4j GraphML dışa aktarıcıları
│   ├── output_handler.py        # Premium Executive HTML (KPI, güven çubuğu, filtreli tablo, Print-to-PDF) + diff raporları
│   ├── webhooks.py              # Discord / Slack / Telegram / Generic JSON --diff bildirim motoru
│   ├── logger.py                # Döngüsel denetim logları (logs/diosint.log)
│   └── validators.py            # Hedef doğrulama, path traversal ve dosya boyutu sınır korumaları
│
├── modules/                     # Pasif OSINT İstihbarat Modülleri
│   ├── rdap_lookup.py           # Pasif RDAP / WHOIS (alan adı yaşı, registrar, NS, DNSSEC, IP CIDR)
│   ├── subdomain_recon.py       # crt.sh + HackerTarget + OTX + Wayback CDX + DoH DNS + CNAME takeover
│   ├── ip_lookup.py             # HTTPS ipwho.is + ip-api.com failover + PTR DNS + RDAP CIDR/Prefix
│   ├── phone_lookup.py          # E.164 doğrulama, 120+ ülke, TR GSM operatör/sabit il kodu & zaman dilimi
│   ├── username_lookup.py       # Canlı Rich progress bar'lı 40+ YAML platform + GitHub commit e-posta çıkarımı
│   ├── email_osint.py           # RFC 5322, DoH MX listesi, HIBP ve 12 servis hesap varlığı kontrolü
│   ├── metadata_extractor.py    # Görsel EXIF/GPS + PDF, DOCX, XLSX güvenli meta veri çıkarımı
│   ├── scraper.py               # 55+ YAML imza, SSL/TLS, DNS, robots/sitemap/security.txt ve .map keşfi
│   ├── darkweb.py               # Ahmia .onion pasif arama
│   ├── geoint.py                # Nominatim ters coğrafi kodlama
│   └── network_mapper.py        # Güven skorlu & ilişki tipli NetworkX / pyvis / PNG / GraphML grafiği
│
├── rules/                       # YAML platform, web imza ve CNAME takeover kuralları
├── plugins/                     # Dinamik keşfedilen özel Python OSINT eklentileri
├── data/                        # SQLite veritabanı (diosint.db) ve önbellek (cache.db)
├── logs/                        # Döngüsel denetim logları (diosint.log)
├── reports/                     # Executive HTML, JSON, CSV, STIX, MISP, GraphML çıktıları
└── tests/                       # Tamamen offline / mock pytest test paketi
```
