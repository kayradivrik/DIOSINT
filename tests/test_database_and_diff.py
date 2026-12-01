"""
tests/test_database_and_diff.py — SQLite Kalıcı Katman ve --diff Testleri
"""

from __future__ import annotations

from pathlib import Path

from core.database import DiosintDatabase
from core.diff_engine import compare_scans
from core.normalizer import build_scan_session


def test_database_crud_and_history(tmp_path: Path) -> None:
    db_file = tmp_path / "test_diosint.db"
    db = DiosintDatabase(db_path=db_file)

    raw_sub = {
        "domain": "example.org",
        "total": 2,
        "subdomains": ["api.example.org", "www.example.org"],
        "subdomain_details": [
            {
                "subdomain": "api.example.org",
                "sources": ["crt.sh", "hackertarget"],
                "dns": {"A": ["93.184.216.34"], "AAAA": [], "CNAME": []},
            },
            {
                "subdomain": "www.example.org",
                "sources": ["crt.sh"],
                "dns": {"A": ["93.184.216.34"], "AAAA": [], "CNAME": []},
            },
        ],
        "dns_records": {"A": ["93.184.216.34"], "MX": ["mail.example.org"]},
        "takeover_signals": [],
    }

    session = build_scan_session("subdomains", "example.org", raw_sub)
    scan_id = db.save_scan(session)

    loaded = db.get_scan(scan_id)
    assert loaded is not None
    assert loaded.scan_id == scan_id
    assert loaded.target == "example.org"
    assert len(loaded.entities) >= 3  # domain + 2 subdomains + ip
    assert len(loaded.edges) >= 2
    assert len(loaded.findings) >= 2

    scans = db.list_scans(target="example.org", module="subdomains")
    assert len(scans) == 1
    assert scans[0]["scan_id"] == scan_id

    assert db.delete_scan(scan_id) is True
    assert db.get_scan(scan_id) is None


def test_diff_detects_added_removed_and_changed_records(tmp_path: Path) -> None:
    db = DiosintDatabase(db_path=tmp_path / "diff.db")

    # 1. Tarama: SSL sertifikası v1, 2 subdomain, IP .10
    web_v1 = {
        "url": "https://corp.example.com",
        "domain": "corp.example.com",
        "status_code": 200,
        "title": "Corp Portal",
        "ssl_cert": {
            "valid": True,
            "issuer": "Let's Encrypt R3",
            "subject": "corp.example.com",
            "expires": "Jan 01 00:00:00 2027 GMT",
            "tls_version": "TLSv1.2",
        },
        "security_headers": {"grade": "B", "score": 50, "details": {}},
        "dns_security": {"spf": "v=spf1 ~all", "dmarc": "Yok", "mx": []},
        "technologies": {"Frontend": ["React"], "Web Server": ["nginx"]},
        "emails": ["info@corp.example.com"],
        "source_maps": [],
    }
    s1 = build_scan_session("web_recon", "https://corp.example.com", web_v1)
    s1.timestamp = "2026-01-01T10:00:00+00:00"
    db.save_scan(s1)

    # 2. Tarama: SSL sertifikası değişti (TLSv1.3 + yeni issuer), security score 83,
    # yeni e-posta eklendi, eski teknoloji kalktı, yeni teknoloji geldi
    web_v2 = {
        "url": "https://corp.example.com",
        "domain": "corp.example.com",
        "status_code": 200,
        "title": "Corp Portal",
        "ssl_cert": {
            "valid": True,
            "issuer": "DigiCert Global G2",
            "subject": "corp.example.com",
            "expires": "Dec 31 00:00:00 2027 GMT",
            "tls_version": "TLSv1.3",
        },
        "security_headers": {"grade": "A", "score": 83, "details": {}},
        "dns_security": {"spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject", "mx": []},
        "technologies": {"Frontend": ["Next.js"], "Web Server": ["nginx"]},
        "emails": ["info@corp.example.com", "security@corp.example.com"],
        "source_maps": [{"map_url": "https://corp.example.com/app.js.map", "status_code": 200, "accessible": True}],
    }
    s2 = build_scan_session("web_recon", "https://corp.example.com", web_v2)
    s2.timestamp = "2026-01-02T10:00:00+00:00"
    db.save_scan(s2)

    latest_prev = db.get_latest_scan("https://corp.example.com", module="web_recon", exclude_scan_id=s2.scan_id)
    assert latest_prev is not None
    assert latest_prev.scan_id == s1.scan_id

    diff = compare_scans(latest_prev, s2)
    assert diff.has_changes is True

    # Eklenen: security@corp.example.com, Next.js, source_map
    added_values = " ".join(str(x["value"]) for x in diff.added)
    assert "security@corp.example.com" in added_values
    assert "Next.js" in added_values
    assert "app.js.map" in added_values

    # Eksilen: React
    removed_values = " ".join(str(x["value"]) for x in diff.removed)
    assert "React" in removed_values

    # Değişen: SSL sertifikası ve security headers
    changed_types = {c["type"] for c in diff.changed}
    assert "ssl_certificate" in changed_types
    assert "security_headers" in changed_types


def test_diff_subdomain_and_ip_changes() -> None:
    sub_v1 = {
        "domain": "target.io",
        "subdomains": ["a.target.io", "old.target.io"],
        "subdomain_details": [
            {"subdomain": "a.target.io", "sources": ["crt.sh"], "dns": {"A": ["1.1.1.1"], "AAAA": [], "CNAME": []}},
            {"subdomain": "old.target.io", "sources": ["crt.sh"], "dns": {"A": ["2.2.2.2"], "AAAA": [], "CNAME": []}},
        ],
        "dns_records": {"A": ["1.1.1.1"]},
        "takeover_signals": [],
    }
    sub_v2 = {
        "domain": "target.io",
        "subdomains": ["a.target.io", "new.target.io"],
        "subdomain_details": [
            {"subdomain": "a.target.io", "sources": ["crt.sh"], "dns": {"A": ["9.9.9.9"], "AAAA": [], "CNAME": []}},
            {"subdomain": "new.target.io", "sources": ["otx"], "dns": {"A": ["3.3.3.3"], "AAAA": [], "CNAME": []}},
        ],
        "dns_records": {"A": ["9.9.9.9"]},
        "takeover_signals": [],
    }

    diff = compare_scans(
        build_scan_session("subdomains", "target.io", sub_v1),
        build_scan_session("subdomains", "target.io", sub_v2),
    )
    assert any(x["value"] == "new.target.io" for x in diff.added)
    assert any(x["value"] == "old.target.io" for x in diff.removed)
    assert any(c["key"] == "a.target.io" and "ips" in c["changes"] for c in diff.changed)
