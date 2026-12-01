"""
tests/test_v4_features.py — DIOSINT v4.0 Kapsamlı Offline/Mock Testleri
=======================================================================
Test edilen v4.0 yetenekleri:
- Pasif RDAP / WHOIS (domain yaşı, yeni kayıt phishing sinyali, IP CIDR)
- E.164 120+ ülke & TR mobil/sabit hat telefon analizi
- HTTPS-öncelikli IP lookup (ipwho.is + ip-api.com failover + RDAP CIDR)
- Toplu hedef taraması (--targets-file) ve Full Target Recon
- Premium Executive HTML raporu (KPI, güven çubuğu, filtre, Print-to-PDF, XSS kaçışı) & --diff-out
- Discord / Slack / Telegram Webhook bildirimleri
- Sistem teşhisi (doctor) & --raw-json CLI çıktısı
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

import main as cli_main
from core.batch_engine import load_targets_file, run_batch_scan, run_full_target_recon
from core.database import DiosintDatabase
from core.diff_engine import compare_scans
from core.doctor import run_doctor
from core.normalizer import build_scan_session
from modules.ip_lookup import lookup_ip
from modules.phone_lookup import analyze_phone
from modules.rdap_lookup import lookup_rdap, parse_rdap_domain, parse_rdap_ip
from utils.cache_manager import ResponseCache
from utils.http_client import ResilientHTTPClient
from utils.output_handler import generate_html_report, save_diff_report, save_report
from utils.webhooks import notify_diff_changes

runner = CliRunner()


# ── 1. RDAP / WHOIS Modülü ──────────────────────────────────────────────────

def test_rdap_domain_parser_and_new_domain_risk_signal() -> None:
    recent_date = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()
    expiry_date = (datetime.now(timezone.utc) + timedelta(days=360)).isoformat()

    payload = {
        "ldhName": "fresh-login.example",
        "handle": "DOM-123",
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": recent_date},
            {"eventAction": "expiration", "eventDate": expiry_date},
        ],
        "nameservers": [{"ldhName": "NS1.EXAMPLE.NET"}, {"ldhName": "NS2.EXAMPLE.NET"}],
        "secureDNS": {"delegationSigned": True},
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
                "entities": [
                    {
                        "roles": ["abuse"],
                        "vcardArray": ["vcard", [["email", {}, "text", "abuse@registrar.example"]]],
                    }
                ],
            }
        ],
    }

    parsed = parse_rdap_domain(payload, "fresh-login.example")
    assert parsed["registrar"] == "Example Registrar Inc."
    assert parsed["abuse_email"] == "abuse@registrar.example"
    assert parsed["dnssec_signed"] is True
    assert parsed["nameservers"] == ["ns1.example.net", "ns2.example.net"]
    assert parsed["domain_age_days"] is not None and parsed["domain_age_days"] <= 6
    assert len(parsed["risk_signals"]) >= 1

    # Normalizer entegrasyonu
    session = build_scan_session("rdap", "fresh-login.example", parsed)
    assert any(e.entity_type == "email" and e.value == "abuse@registrar.example" for e in session.entities)
    assert any(edge.edge_type == "USES_NAMESERVER" for edge in session.edges)
    assert any(f.category == "rdap_risk" for f in session.findings)


def test_rdap_ip_parser() -> None:
    payload = {
        "handle": "NET-1-1-1-0-1",
        "name": "APNIC-LABS",
        "country": "AU",
        "startAddress": "1.1.1.0",
        "endAddress": "1.1.1.255",
        "cidr0_cidrs": [{"v4prefix": "1.1.1.0", "length": 24}],
        "entities": [{"vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."]]]}],
    }
    parsed = parse_rdap_ip(payload, "1.1.1.1")
    assert parsed["cidrs"] == ["1.1.1.0/24"]
    assert parsed["organization"] == "Cloudflare, Inc."
    assert parsed["network_name"] == "APNIC-LABS"


# ── 2. Gelişmiş Phone Lookup (120+ Ülke & TR GSM/Sabit) ─────────────────────

def test_phone_lookup_turkey_mobile_landline_and_international() -> None:
    tr_mob = analyze_phone("+90 532 123 45 67", display=False)
    assert tr_mob["valid_e164"] is True
    assert tr_mob["value"] == "+905321234567"
    assert tr_mob["context"]["iso"] == "TR"
    assert "Turkcell" in tr_mob["context"]["carrier_hint"]
    assert tr_mob["context"]["line_type"] == "Mobil (GSM)"

    tr_local = analyze_phone("05421234567", display=False)
    assert tr_local["value"] == "+905421234567"
    assert "Vodafone" in tr_local["context"]["carrier_hint"]

    tr_ist = analyze_phone("+902125551234", display=False)
    assert "İstanbul" in tr_ist["context"]["region_hint"]
    assert "Sabit" in tr_ist["context"]["line_type"]

    ua = analyze_phone("+380501234567", display=False)
    assert ua["context"]["iso"] == "UA"
    assert ua["context"]["country_code"] == "+380"

    ae = analyze_phone("+971501234567", display=False)
    assert ae["context"]["iso"] == "AE"


# ── 3. HTTPS-Öncelikli IP Lookup + Failover + RDAP CIDR ─────────────────────

@pytest.mark.asyncio
async def test_ip_lookup_https_primary_and_rdap_enrichment(tmp_path: Path) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if "ipwho.is" in u:
            return httpx.Response(
                200,
                json={
                    "success": True,
                    "ip": "1.1.1.1",
                    "country": "Australia",
                    "country_code": "AU",
                    "region": "Queensland",
                    "city": "Brisbane",
                    "latitude": -27.47,
                    "longitude": 153.02,
                    "connection": {"asn": 13335, "org": "Cloudflare, Inc.", "isp": "Cloudflare"},
                    "timezone": {"id": "Australia/Brisbane"},
                },
            )
        if "rdap.org/ip" in u:
            return httpx.Response(
                200,
                json={
                    "name": "APNIC-LABS",
                    "cidr0_cidrs": [{"v4prefix": "1.1.1.0", "length": 24}],
                },
            )
        return httpx.Response(404)

    client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "ip.db", enabled=False),
        use_cache=False,
        transport=httpx.MockTransport(handler),
    )
    res = await lookup_ip("1.1.1.1", client=client)
    assert res["geolocation"]["provider"] == "ipwho.is (HTTPS)"
    assert res["cidrs"] == ["1.1.1.0/24"]
    assert res["confidence"]["level"] == "HIGH"


# ── 4. Batch Scan (--targets-file) & Full Target Recon ──────────────────────

@pytest.mark.asyncio
async def test_batch_scan_and_full_target_recon(tmp_path: Path) -> None:
    tfile = tmp_path / "targets.txt"
    tfile.write_text("# yorum\n+905321112233\n+4915112345678\n+905321112233\n", encoding="utf-8")
    loaded = load_targets_file(tfile)
    assert loaded == ["+905321112233", "+4915112345678"]

    async def mock_phone(t: str):
        return analyze_phone(t, display=False)

    session, rows = await run_batch_scan(
        loaded,
        module="phone",
        runners={"phone": mock_phone},
        show_progress=False,
    )
    assert len(rows) == 2
    assert len(session.entities) == 2

    # Full Target Recon (domain -> rdap + subdomains + web_recon + ip)
    ran_modules: list[str] = []

    async def fake_rdap(t: str):
        ran_modules.append("rdap")
        return {"target": t, "rdap_type": "domain", "registrar": "TestReg", "nameservers": ["ns1.test.org"]}

    async def fake_subs(t: str):
        ran_modules.append("subdomains")
        return {"domain": t, "subdomains": [f"api.{t}"], "subdomain_details": [], "dns_records": {}, "takeover_signals": []}

    async def fake_web(t: str):
        ran_modules.append("web_recon")
        return {"url": t, "domain": "test.org", "status_code": 200, "technologies": {"Frontend": ["React"]}, "emails": []}

    async def fake_ip(t: str):
        ran_modules.append("ip")
        return {"target": t, "ip": "203.0.113.9", "query_ip": "203.0.113.9", "is_domain": True, "geolocation": {"status": "success", "country": "US"}}

    recon_session, recon_steps = await run_full_target_recon(
        "test.org",
        runners={"rdap": fake_rdap, "subdomains": fake_subs, "web_recon": fake_web, "ip": fake_ip},
    )
    assert set(ran_modules) == {"rdap", "subdomains", "web_recon", "ip"}
    assert len(recon_steps) == 4
    assert len(recon_session.entities) >= 3


# ── 5. Premium Executive HTML Report, --diff-out & Webhooks ─────────────────

@pytest.mark.asyncio
async def test_executive_html_report_diff_out_and_webhooks(tmp_path: Path) -> None:
    s1 = build_scan_session("phone", "+905321234567", analyze_phone("+905321234567", display=False))
    s2 = build_scan_session("phone", "+905321234567", analyze_phone("+905421234567", display=False))
    diff = compare_scans(s1, s2)
    assert diff.has_changes is True

    # XSS kaçış testi dahil Executive HTML üretimi
    html = generate_html_report(
        {"note": "<script>alert(1)</script>"},
        "phone",
        "<img src=x onerror=alert(1)>",
        "01.12.2026 15:00:00",
        session=s2,
        diff_report=diff,
    )
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "@media print" in html
    assert "Confidence Score Distribution" in html
    assert "Değişiklik Takibi (--diff)" in html

    # save_report ve save_diff_report yalnızca tmp_path içine yazmalı
    rep_html = save_report(s2.raw_result, "phone", "+905421234567", session=s2, diff_report=diff, output_dir=tmp_path)
    assert rep_html.exists()
    diff_files = save_diff_report(diff, output_dir=tmp_path)
    assert diff_files["json"].exists() and diff_files["html"].exists()

    # Discord & Slack webhook mock testi
    sent_payloads: list[tuple[str, dict]] = []

    def wh_handler(req: httpx.Request) -> httpx.Response:
        sent_payloads.append((str(req.url), json.loads(req.content.decode("utf-8"))))
        return httpx.Response(204)

    wh_client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "wh.db", enabled=False),
        use_cache=False,
        transport=httpx.MockTransport(wh_handler),
    )
    wh_res = await notify_diff_changes(
        diff,
        webhook_url="https://discord.com/api/webhooks/12345/token",
        client=wh_client,
    )
    assert len(wh_res) == 1
    assert wh_res[0]["channel"] == "discord"
    assert wh_res[0]["ok"] is True
    assert "embeds" in sent_payloads[0][1]


# ── 6. Doctor & --raw-json CLI Doğrulaması ──────────────────────────────────

def test_doctor_and_raw_json_cli(tmp_path: Path, monkeypatch) -> None:
    rep = run_doctor()
    assert rep["overall_ok"] is True
    assert rep["version"] == "4.0.0"

    test_db = DiosintDatabase(db_path=tmp_path / "raw_cli.db")
    monkeypatch.setattr(cli_main, "db", test_db)
    monkeypatch.setattr("utils.output_handler.REPORTS_DIR", tmp_path)
    monkeypatch.setattr("utils.exporters.REPORTS_DIR", tmp_path)

    res = runner.invoke(cli_main.app, ["--raw-json", "phone", "-t", "+905321234567", "-o", "none"])
    assert res.exit_code == 0
    parsed = json.loads(res.output)
    assert parsed["module"] == "phone"
    assert parsed["results"]["value"] == "+905321234567"

    res_doc = runner.invoke(cli_main.app, ["--raw-json", "doctor"])
    assert res_doc.exit_code == 0
    doc_json = json.loads(res_doc.output)
    assert doc_json["overall_ok"] is True


# ── 7. Active Recon Yetki Kilidi & Mock Probing Testleri ────────────────────

@pytest.mark.asyncio
async def test_active_recon_requires_authorization_and_normalizes(tmp_path: Path) -> None:
    from modules.active_recon import AuthorizationRequiredError, probe_http_host, run_active_recon

    # authorized=False iken KESİNLİKLE PermissionError fırlatmalı
    with pytest.raises(AuthorizationRequiredError):
        await run_active_recon("example.com", authorized=False, display=False)

    # Mock HTTP probing + normalizer testi
    def handler(req: httpx.Request) -> httpx.Response:
        if str(req.url).endswith("/favicon.ico"):
            return httpx.Response(200, text="FAKEICO")
        return httpx.Response(
            200,
            headers={"Server": "nginx/1.25", "X-Powered-By": "FastAPI"},
            text="<html><head><title>Authorized Test App</title></head><body>OK</body></html>",
        )

    client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "act.db", enabled=False),
        use_cache=False,
        transport=httpx.MockTransport(handler),
    )
    probe = await probe_http_host("https://auth-test.example", client=client)
    assert probe["alive"] is True
    assert probe["status_code"] == 200
    assert probe["title"] == "Authorized Test App"
    assert probe["server"] == "nginx/1.25"
    assert probe["favicon_md5"] is not None

    # Normalizer: open_ports + live_http + TLS SAN varlık ve kenarlarını çıkarmalı
    sample_active = {
        "mode": "active_authorized",
        "target": "auth-test.example",
        "host": "auth-test.example",
        "is_ip": False,
        "resolved_ips": ["203.0.113.55"],
        "wildcard_dns": {"wildcard_detected": False, "wildcard_ips": []},
        "http_probes": [probe],
        "alive_http_count": 1,
        "open_ports": [{"port": 443, "service": "HTTPS", "state": "open", "banner": ""}],
        "open_ports_count": 1,
        "tls": {"valid": True, "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "issuer": "Let's Encrypt", "not_after": "2027", "sans": ["api.auth-test.example"], "sans_count": 1},
    }
    session = build_scan_session("active_recon", "auth-test.example", sample_active)
    edge_types = {e.edge_type for e in session.edges}
    assert {"RESOLVES_TO", "EXPOSES_PORT", "HOSTS_LIVE_HTTP", "TLS_SAN"} <= edge_types

