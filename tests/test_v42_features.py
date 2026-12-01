"""
tests/test_v42_features.py — Evidence Ledger, OPSEC Anon Mode, Cyber Case Wizard,
Offline Demo ve TR/EN i18n Testleri
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

import main as cli_main
from core.case_wizard import CaseSeeds, run_cyber_case
from core.confidence import evaluate_confidence
from core.database import DiosintDatabase
from core.demo_engine import run_offline_demo
from core.normalizer import build_scan_session
from modules.active_recon import run_active_recon
from utils.cache_manager import ResponseCache
from utils.i18n import get_language, set_language, t
from utils.opsec import AnonymousModeError, normalize_tor_proxy_url, opsec
from utils.output_handler import generate_html_report
from web.studio_app import create_studio_app

runner = CliRunner()


# ── 1. Evidence Ledger (Kanıt İzi) + SQLite Roundtrip + HTML Render ─────────

def test_evidence_ledger_spf_dns_proof_db_and_html(tmp_path: Path) -> None:
    raw_web = {
        "url": "https://proof.example",
        "domain": "proof.example",
        "status_code": 200,
        "title": "Proof Site",
        "ssl_cert": {"valid": True, "issuer": "DigiCert", "expires": "Dec 2027", "tls_version": "TLSv1.3"},
        "security_headers": {"grade": "A", "score": 100, "details": {}},
        "dns_security": {
            "spf": "v=spf1 include:_spf.proof.example -all",
            "dmarc": "v=DMARC1; p=reject",
            "mx": ["mx.proof.example"],
        },
        "technologies": {"Frontend": ["Next.js"]},
        "emails": ["sec@proof.example"],
        "source_maps": [],
    }
    session = build_scan_session("web_recon", "https://proof.example", raw_web)
    ledger = session.evidence_ledger()
    assert len(ledger) >= 5

    # SPF bulgusunun hangi DoH DNS TXT yanıtına dayandığı Kanıt İzinde yer almalı
    spf_entries = [ev for ev in ledger if "SPF" in str(ev["subject"])]
    assert len(spf_entries) == 1
    assert spf_entries[0]["source"] == "dns.google (DoH)"
    assert "v=spf1 include:_spf.proof.example -all" in json.dumps(spf_entries[0]["raw_data"])

    # SQLite'a kaydet & geri yükle -> evidence_json eksiksiz geri gelmeli
    db = DiosintDatabase(db_path=tmp_path / "ev.db")
    db.save_scan(session)
    reloaded = db.get_scan(session.scan_id)
    assert reloaded is not None
    assert len(reloaded.evidence_ledger()) == len(ledger)

    # Executive HTML raporu Evidence Ledger bölümünü render etmeli
    html = generate_html_report(raw_web, "web_recon", "https://proof.example", "01.12.2026", session=reloaded)
    assert "Evidence Ledger" in html
    assert "dns.google (DoH)" in html


# ── 2. Fail-Closed Anonim Mod (OPSEC) ───────────────────────────────────────

@pytest.mark.asyncio
async def test_opsec_fail_closed_and_active_recon_lockout() -> None:
    assert normalize_tor_proxy_url("socks5://127.0.0.1:9050") == "socks5h://127.0.0.1:9050"

    # Kapalı porta fail-closed reddetmeli (asla doğrudan bağlantıya düşmemeli)
    with pytest.raises(AnonymousModeError):
        opsec.enable(proxy_url="socks5h://127.0.0.1:19999", verify_tor=True)
    assert opsec.anonymous_mode is False

    # Test amaçlı verify_tor=False ile aktifleştirip korumaları doğrula
    try:
        opsec.enable(proxy_url="socks5h://127.0.0.1:9050", verify_tor=False, ephemeral=True)
        assert opsec.anonymous_mode is True

        # Başlık temizliği (Referer / X-Forwarded-For / DNT silinmeli)
        cleaned = opsec.sanitize_headers({"Referer": "https://secret.local", "X-Forwarded-For": "1.2.3.4", "Accept": "*/*"})
        assert "Referer" not in cleaned
        assert "X-Forwarded-For" not in cleaned
        assert cleaned["Connection"] == "close"

        # Anonim modda Aktif Tarama güvenlik nedeniyle engellenmeli!
        with pytest.raises(AnonymousModeError):
            await run_active_recon("example.com", authorized=True, display=False)
    finally:
        opsec.disable()


# ── 3. Cyber Security Mode (Vaka Sihirbazı & Çapraz Korelasyon) ─────────────

@pytest.mark.asyncio
async def test_cyber_case_wizard_cross_correlates_multiple_seeds() -> None:
    async def mock_username(u: str):
        return [
            {
                "platform": "GitHub",
                "category": "Geliştirici",
                "value": f"https://github.com/{u}",
                "found": True,
                "status_code": 200,
                "metadata": {"emails": ["alice@corp-case.example"]},
                "confidence": evaluate_confidence("api_verified").to_dict(),
            }
        ]

    async def mock_email(em: str):
        return {
            "email": em,
            "valid_format": True,
            "domain": "corp-case.example",
            "mx_record_exists": True,
            "mx_records": ["mx.corp-case.example"],
            "registered_services": {},
            "breaches": [],
            "breach_count": 0,
        }

    async def mock_rdap(dom: str):
        return {"target": dom, "rdap_type": "domain", "registrar": "TestReg", "nameservers": ["ns1.corp-case.example"]}

    async def mock_subs(dom: str):
        return {"domain": dom, "subdomains": [f"api.{dom}"], "subdomain_details": [], "dns_records": {}, "takeover_signals": []}

    async def mock_web(url: str):
        return {"url": url, "domain": "corp-case.example", "status_code": 200, "emails": ["alice@corp-case.example"], "technologies": {}}

    seeds = CaseSeeds(
        case_name="case_alpha",
        subject_name="Alice Ops",
        usernames=["alice_dev"],
        emails=["alice@corp-case.example"],
        domains=["corp-case.example"],
    )

    session, meta = await run_cyber_case(
        seeds,
        max_pivot_depth=0,
        runners={
            "username": mock_username,
            "email": mock_email,
            "rdap": mock_rdap,
            "subdomains": mock_subs,
            "web_recon": mock_web,
        },
    )

    # alice@corp-case.example hem username hem email hem web_recon'dan çıktı -> çapraz korelasyon!
    corr_vals = {c["value"] for c in meta["cross_correlations"]}
    assert "alice@corp-case.example" in corr_vals
    assert "corp-case.example" in corr_vals
    assert len(session.evidence_ledger()) >= 6


# ── 4. Tek Komutluk Çevrimdışı Demo & Studio /api/demo ──────────────────────

def test_offline_demo_and_studio_edge_evidence(tmp_path: Path, monkeypatch) -> None:
    test_db = DiosintDatabase(db_path=tmp_path / "demo.db")
    res = run_offline_demo(database=test_db, output_dir=tmp_path, export_files=True, display=False)

    assert res["diff"]["has_changes"] is True
    assert res["evidence_count"] >= 10
    assert Path(res["html_report"]).exists()
    assert set(res["exports"].keys()) == {"stix", "misp", "graphml"}

    # Studio API: /api/demo + /graph edge evidence kontrolü
    app = create_studio_app(database=test_db, cache=ResponseCache(db_path=tmp_path / "dc.db"))
    client = TestClient(app)

    r_demo = client.post("/api/demo")
    assert r_demo.status_code == 200
    curr_id = r_demo.json()["current_scan_id"]

    r_graph = client.get(f"/api/scans/{curr_id}/graph")
    assert r_graph.status_code == 200
    g = r_graph.json()
    assert len(g["nodes"]) >= 4
    assert len(g["links"]) >= 3
    assert any(len(lk.get("evidence", [])) >= 1 for lk in g["links"])

    # CLI: python main.py --raw-json demo --no-files
    monkeypatch.setattr(cli_main, "db", test_db)
    monkeypatch.setattr("core.demo_engine.global_db", test_db)
    r_cli = runner.invoke(cli_main.app, ["--raw-json", "demo", "--no-files"])
    assert r_cli.exit_code == 0
    cli_data = json.loads(r_cli.output)
    assert cli_data["diff"]["has_changes"] is True


# ── 5. Türkçe / İngilizce Dil Desteği (i18n) ────────────────────────────────

def test_i18n_tr_en_switching() -> None:
    prev = get_language()
    try:
        set_language("tr", persist=False)
        assert get_language() == "tr"
        assert "Türkçe" in t("lang_switched")

        set_language("en", persist=False)
        assert get_language() == "en"
        assert "English" in t("lang_switched")
        assert "Offline Demo" in t("menu_28")
    finally:
        set_language(prev, persist=False)
