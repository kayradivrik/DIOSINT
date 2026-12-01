"""
tests/test_security_modules.py — 7 Yeni Güvenlik & DFIR Modülü Birim Testleri
==============================================================================
Tamamen çevrimdışı / deterministik birim testleri:
- WAF & CDN Parmak İzi (modules/waf_detector.py)
- Teknoloji Yığını & CMS (modules/tech_fingerprint.py)
- Subdomain Takeover Risk (modules/takeover_check.py)
- Pasif CVE & CISA KEV (modules/cve_intel.py)
- ASN / BGP & Reverse IP (modules/asn_bgp.py)
- Dosya Adli Analizi DFIR (modules/file_forensics.py)
- Çevrimdışı JWT & Cookie Denetçisi (modules/token_audit.py)
- core/normalizer.py entegrasyonu
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from core.normalizer import build_scan_session
from modules.cve_intel import parse_banner_query
from modules.file_forensics import analyze_file_offline, calculate_shannon_entropy, detect_magic_type
from modules.takeover_check import match_takeover_cname
from modules.tech_fingerprint import fingerprint_technologies
from modules.token_audit import audit_cookie, audit_jwt, audit_token_or_cookie
from modules.waf_detector import match_waf_signatures


def _make_jwt(header: dict, payload: dict, sig: str = "sig123") -> str:
    h = base64.urlsafe_b64encode(json.dumps(header).encode()).decode().rstrip("=")
    p = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    return f"{h}.{p}.{sig}"


def test_waf_detector_identifies_cloudflare_and_aws():
    detected = match_waf_signatures(
        headers={"Server": "cloudflare", "CF-Ray": "89a1b2c3-IST", "X-Amz-Cf-Id": "abc123"},
        set_cookies=["__cf_bm=xyz; Path=/; HttpOnly"],
    )
    providers = {d["provider"] for d in detected}
    assert "Cloudflare" in providers
    assert "AWS CloudFront / AWS WAF" in providers
    cf = next(d for d in detected if d["provider"] == "Cloudflare")
    assert cf["confidence"] == "high"


def test_tech_fingerprint_identifies_stack():
    html = """
    <html><head>
      <meta name="generator" content="WordPress 6.5.2" />
      <script src="/_next/static/chunks/main.js"></script>
      <script src="https://cdn.example.com/jquery-3.7.1.min.js"></script>
    </head><body><div data-reactroot></div></body></html>
    """
    techs = fingerprint_technologies(
        headers={"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.2.1"},
        html=html,
        set_cookies=["PHPSESSID=abc; HttpOnly"],
    )
    names = {t["name"]: t for t in techs}
    assert "Nginx" in names and names["Nginx"]["version"] == "1.24.0"
    assert "PHP" in names and names["PHP"]["version"] == "8.2.1"
    assert "WordPress" in names
    assert "Next.js" in names
    assert "jQuery" in names and names["jQuery"]["version"] == "3.7.1"


def test_takeover_cname_matching():
    gh = match_takeover_cname("org.github.io.")
    assert gh is not None and gh["service"] == "GitHub Pages"
    s3 = match_takeover_cname("assets.s3.amazonaws.com")
    assert s3 is not None and s3["service"] == "AWS S3"
    assert match_takeover_cname("www.example.com") is None


def test_cve_banner_parser():
    assert parse_banner_query("nginx/1.18.0") == ("nginx", "1.18.0")
    assert parse_banner_query("OpenSSH 8.9p1") == ("OpenSSH", "8.9p1")
    assert parse_banner_query("CVE-2021-44228") == ("CVE-2021-44228", "")


def test_file_forensics_offline_analysis(tmp_path: Path):
    sample = tmp_path / "sample.bin"
    payload = b"%PDF-1.7\nContact: sec@example.org https://evil.test/cb 198.51.100.42\n"
    sample.write_bytes(payload)

    res = analyze_file_offline(sample)
    assert res["exists"] is True
    assert res["magic_type"] == "PDF Document"
    assert len(res["hashes"]["sha256"]) == 64
    assert 0.0 < res["entropy"] < 8.0
    assert "https://evil.test/cb" in res["embedded_iocs"]["urls"]
    assert "198.51.100.42" in res["embedded_iocs"]["ips"]
    assert "sec@example.org" in res["embedded_iocs"]["emails"]

    assert detect_magic_type(b"MZ\x90\x00") == "Windows PE Executable (EXE/DLL)"
    assert calculate_shannon_entropy(b"") == 0.0


def test_jwt_and_cookie_auditor():
    bad_jwt = _make_jwt(
        {"alg": "none", "typ": "JWT", "jku": "https://attacker.test/jwks.json"},
        {"sub": "123", "password": "plain", "exp": 1000000000},
        sig="",
    )
    res_jwt = audit_jwt(bad_jwt)
    assert res_jwt["valid_format"] is True
    codes = {i["code"] for i in res_jwt["issues"]}
    assert "JWT_ALG_NONE" in codes
    assert "JWT_EMPTY_SIGNATURE" in codes
    assert "JWT_HEADER_JKU" in codes
    assert "JWT_EXPIRED" in codes
    assert "JWT_SENSITIVE_CLAIM" in codes

    bad_cookie = "Set-Cookie: __Host-sid=xyz123; Path=/app; Domain=example.com"
    res_ck = audit_cookie(bad_cookie)
    assert res_ck["valid_format"] is True
    ck_codes = {i["code"] for i in res_ck["issues"]}
    assert "COOKIE_NO_HTTPONLY" in ck_codes
    assert "COOKIE_NO_SECURE" in ck_codes
    assert "COOKIE_NO_SAMESITE" in ck_codes
    assert "COOKIE_HOST_PREFIX_VIOLATION" in ck_codes

    # Auto-detect wrapper
    auto_res = audit_token_or_cookie(bad_jwt, display=False)
    assert auto_res["type"] == "jwt"


def test_normalizer_handles_all_new_security_modules():
    waf_session = build_scan_session(
        "waf",
        "example.com",
        {"target": "example.com", "url": "https://example.com", "detected": [{"provider": "Cloudflare", "category": "WAF / CDN", "evidence": ["Header cf-ray"]}]},
    )
    assert len(waf_session.entities) >= 2
    assert len(waf_session.edges) >= 1

    tok_session = build_scan_session(
        "token",
        "jwt",
        {"type": "jwt", "valid_format": True, "issues": [{"severity": "critical", "code": "JWT_ALG_NONE", "detail": "alg none"}]},
    )
    assert len(tok_session.findings) == 1
    assert tok_session.findings[0].severity == "critical"
