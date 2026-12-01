"""
tests/test_modules_parsers.py — Modül Ayrıştırıcıları, Forensics, Subdomain,
Web Recon, Username, Email ve YAML/Eklenti Mimarisi Offline/Mock Testleri
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import httpx
import pytest
from PIL import Image

from core.plugin_manager import PluginManager
from modules.metadata_extractor import extract_metadata
from modules.scraper import (
    detect_technologies,
    discover_source_maps,
    extract_sourcemap_candidates,
    parse_robots_txt,
    parse_security_txt,
    parse_sitemap_xml,
)
from modules.subdomain_recon import (
    detect_cname_takeover_signals,
    discover_subdomains,
    parse_crtsh_payload,
    parse_hackertarget_payload,
    parse_otx_payload,
    parse_wayback_payload,
)
from modules.username_lookup import lookup_username
from utils.cache_manager import ResponseCache
from utils.http_client import ResilientHTTPClient


# ── 1. Subdomain Multi-Source Parsers & Takeover Detection ──────────────────

def test_subdomain_parsers_and_takeover_signals() -> None:
    crt = parse_crtsh_payload(
        [{"name_value": "*.api.example.com\nwww.example.com\nother.net"}],
        "example.com",
    )
    assert crt == {"api.example.com", "www.example.com"}

    ht = parse_hackertarget_payload("mail.example.com,1.2.3.4\napi.example.com,1.2.3.5\n", "example.com")
    assert ht == {"mail.example.com", "api.example.com"}

    otx = parse_otx_payload(
        {"passive_dns": [{"hostname": "dev.example.com"}, {"hostname": "unrelated.org"}]},
        "example.com",
    )
    assert otx == {"dev.example.com"}

    wb = parse_wayback_payload(
        [["original"], ["https://docs.example.com/v1/guide"], ["http://api.example.com:8080/test"]],
        "example.com",
    )
    assert wb == {"docs.example.com", "api.example.com"}

    # Pasif CNAME dangling / takeover sinyali (A kaydı boş -> dangling=True)
    sigs = detect_cname_takeover_signals(
        "blog.example.com",
        cname_targets=["acme-blog.github.io"],
        a_records=[],
        aaaa_records=[],
        cname_rcode=3,
    )
    assert len(sigs) == 1
    assert sigs[0]["provider"] == "GitHub Pages"
    assert sigs[0]["dangling_dns"] is True
    assert sigs[0]["risk"] == "high"


@pytest.mark.asyncio
async def test_discover_subdomains_end_to_end_mock(tmp_path: Path) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "crt.sh" in url:
            return httpx.Response(200, json=[{"name_value": "api.example.com\nblog.example.com"}])
        if "hackertarget" in url:
            return httpx.Response(200, text="api.example.com,1.1.1.1\ncdn.example.com,2.2.2.2\n")
        if "otx.alienvault.com" in url:
            return httpx.Response(200, json={"passive_dns": [{"hostname": "otx.example.com"}]})
        if "web.archive.org" in url:
            return httpx.Response(200, json=[["original"], ["https://old.example.com/index.html"]])
        if "dns.google/resolve" in url:
            name = req.url.params.get("name", "")
            qtype = req.url.params.get("type", "")
            if name == "blog.example.com" and qtype == "CNAME":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "dead.github.io."}]})
            if name == "blog.example.com" and qtype == "A":
                return httpx.Response(200, json={"Status": 3, "Answer": []})
            if qtype == "A":
                return httpx.Response(200, json={"Status": 0, "Answer": [{"data": "93.184.216.34"}]})
            return httpx.Response(200, json={"Status": 0, "Answer": []})
        return httpx.Response(404)

    client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "sub_cache.db", enabled=False),
        use_cache=False,
        transport=httpx.MockTransport(handler),
    )

    res = await discover_subdomains("example.com", client=client, max_dns_inspect=10)
    assert set(res["subdomains"]) == {
        "api.example.com",
        "blog.example.com",
        "cdn.example.com",
        "old.example.com",
        "otx.example.com",
    }
    assert res["sources"]["crt_sh_count"] == 2
    assert res["sources"]["otx_count"] == 1
    assert res["sources"]["wayback_count"] == 1
    assert any(s["subdomain"] == "blog.example.com" and s["dangling_dns"] for s in res["takeover_signals"])


# ── 2. Image EXIF & PDF / DOCX / XLSX Forensics + Security Guardrails ───────

def test_forensics_jpeg_exif_and_gps(tmp_path: Path) -> None:
    img_path = tmp_path / "sample.jpg"
    img = Image.new("RGB", (32, 32), color=(10, 20, 30))
    exif = img.getexif()
    exif[0x010F] = "Canon"          # Make
    exif[0x0110] = "EOS R5"         # Model
    exif[0x0131] = "DIOSINT-Cam"    # Software
    img.save(img_path, format="JPEG", exif=exif.tobytes())

    res = extract_metadata(img_path)
    assert res["exif_found"] is True
    assert res["metadata"]["Make"] == "Canon"
    assert res["metadata"]["Model"] == "EOS R5"


def test_forensics_docx_xlsx_pdf_and_guardrails(tmp_path: Path) -> None:
    # A) DOCX oluştur (docProps/core.xml + app.xml)
    docx_path = tmp_path / "report.docx"
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">'
        "<dc:title>Gizli Rapor</dc:title>"
        "<dc:creator>analist@corp.example</dc:creator>"
        "<cp:lastModifiedBy>Kayra</cp:lastModifiedBy>"
        "<dcterms:created>2026-03-01T10:00:00Z</dcterms:created>"
        "<dcterms:modified>2026-03-02T12:00:00Z</dcterms:modified>"
        "</cp:coreProperties>"
    )
    app_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
        "<Application>Microsoft Word</Application>"
        "<Company>ACME Cyber</Company>"
        "</Properties>"
    )
    with zipfile.ZipFile(docx_path, "w") as zf:
        zf.writestr("docProps/core.xml", core_xml)
        zf.writestr("docProps/app.xml", app_xml)

    res_docx = extract_metadata(docx_path)
    assert res_docx["metadata_found"] is True
    assert res_docx["metadata"]["Author"] == "analist@corp.example"
    assert res_docx["metadata"]["Title"] == "Gizli Rapor"
    assert res_docx["metadata"]["Software"] == "Microsoft Word"
    assert "analist@corp.example" in res_docx["extracted_emails"]

    # B) XLSX oluştur
    xlsx_path = tmp_path / "sheet.xlsx"
    with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr("docProps/core.xml", core_xml)
        zf.writestr("xl/worksheets/sheet1.xml", "<worksheet/>")
        zf.writestr("xl/worksheets/sheet2.xml", "<worksheet/>")

    res_xlsx = extract_metadata(xlsx_path)
    assert res_xlsx["metadata_found"] is True
    assert res_xlsx["metadata"]["SheetCount"] == "2"

    # C) PDF oluştur
    pdf_path = tmp_path / "brief.pdf"
    pdf_bytes = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Author (Jane Analyst) /Title (OSINT Brief) /Producer (LibreOffice 7.6) "
        b"/CreationDate (D:20260401120000Z) >> endobj\n"
        b"%%EOF\n"
    )
    pdf_path.write_bytes(pdf_bytes)
    res_pdf = extract_metadata(pdf_path)
    assert res_pdf["metadata_found"] is True
    assert res_pdf["metadata"]["Author"] == "Jane Analyst"
    assert res_pdf["metadata"]["Producer"] == "LibreOffice 7.6"

    # D) Güvenlik sınırı: Dosya boyutu aşımı reddedilmeli
    res_oversize = extract_metadata(pdf_path, max_size_mb=0.00001)
    assert "error" in res_oversize

    # E) Güvenlik sınırı: Path traversal reddedilmeli
    sub_dir = tmp_path / "sandbox"
    sub_dir.mkdir()
    res_traversal = extract_metadata(sub_dir / ".." / "brief.pdf", base_dir=sub_dir)
    assert "error" in res_traversal and "traversal" in res_traversal["error"].lower()

    # F) Bozuk/sahte DOCX dosyası çökmeden hata döndürmeli
    bad_docx = tmp_path / "corrupt.docx"
    bad_docx.write_bytes(b"not a zip archive at all")
    res_bad = extract_metadata(bad_docx)
    assert "error" in res_bad


# ── 3. Web Recon Parsers, Source Maps & YAML Signatures ─────────────────────

@pytest.mark.asyncio
async def test_web_recon_parsers_and_sourcemaps(tmp_path: Path) -> None:
    robots = parse_robots_txt("User-agent: *\nDisallow: /admin\nDisallow: /private\nSitemap: https://a.com/sitemap.xml\n")
    assert robots["disallow_count"] == 2
    assert robots["sitemaps"] == ["https://a.com/sitemap.xml"]

    smap_xml = parse_sitemap_xml("<urlset><url><loc>https://a.com/1</loc></url><url><loc>https://a.com/2</loc></url></urlset>")
    assert smap_xml["url_count"] == 2

    sec_txt = parse_security_txt("Contact: mailto:sec@a.com\nExpires: 2027-01-01T00:00:00Z\nPolicy: https://a.com/policy\n")
    assert sec_txt["Contact"] == "mailto:sec@a.com"

    html = """
    <html><head><script src="/static/app.bundle.js"></script></head>
    <body><div id="__NEXT_DATA__"></div><!-- //# sourceMappingURL=/static/inline.js.map --></body></html>
    """
    techs = detect_technologies(html, {"server": "cloudflare", "x-vercel-id": "iad1::abc"})
    assert "Next.js" in techs.get("Frontend", [])
    assert "Cloudflare" in techs.get("CDN/Proxy", [])
    assert "Vercel" in techs.get("Cloud", [])

    candidates = extract_sourcemap_candidates(html, "https://app.example.com")
    assert "https://app.example.com/static/app.bundle.js.map" in candidates
    assert "https://app.example.com/static/inline.js.map" in candidates

    def handler(req: httpx.Request) -> httpx.Response:
        if str(req.url).endswith("app.bundle.js.map"):
            return httpx.Response(200, text='{"version": 3, "sources": ["src/index.ts"], "mappings": "AAAA"}')
        return httpx.Response(404)

    client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "web_cache.db", enabled=False),
        use_cache=False,
        transport=httpx.MockTransport(handler),
    )
    maps = await discover_source_maps(html, "https://app.example.com", client=client)
    accessible = [m for m in maps if m["accessible"]]
    assert len(accessible) == 1
    assert accessible[0]["valid_sourcemap"] is True


# ── 4. Username Lookup + GitHub Commit Email Extraction (Mock) ──────────────

@pytest.mark.asyncio
async def test_username_lookup_with_github_api_and_partial_failure(tmp_path: Path) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        u = str(req.url)
        if u == "https://github.com/octodev":
            return httpx.Response(200, text="<html><title>octodev</title></html>")
        if u == "https://api.github.com/users/octodev":
            return httpx.Response(200, json={"name": "Octo Dev", "blog": "https://octodev.io", "public_repos": 12})
        if u == "https://api.github.com/users/octodev/events/public":
            return httpx.Response(
                200,
                json=[{"payload": {"commits": [{"author": {"email": "octo@octodev.io"}}]}}],
            )
        if "broken.local" in u:
            raise httpx.ConnectError("unreachable host")
        return httpx.Response(404, text="User not found")

    client = ResilientHTTPClient(
        cache=ResponseCache(db_path=tmp_path / "user_cache.db", enabled=False),
        use_cache=False,
        max_retries=1,
        transport=httpx.MockTransport(handler),
    )
    custom_platforms = {
        "GitHub": {"url": "https://github.com/{username}", "cat": "Geliştirici", "confidence_mode": "api_verified"},
        "BrokenSite": {"url": "https://broken.local/{username}", "cat": "Test"},
        "MissingSite": {"url": "https://missing.local/{username}", "cat": "Test"},
    }

    results = await lookup_username("octodev", client=client, platforms=custom_platforms)
    by_name = {r.platform: r for r in results}

    assert by_name["GitHub"].found is True
    assert by_name["GitHub"].confidence.level.value == "HIGH"
    assert "octo@octodev.io" in by_name["GitHub"].metadata["emails"]
    assert by_name["BrokenSite"].found is False and by_name["BrokenSite"].error is not None
    assert by_name["MissingSite"].found is False


# ── 5. YAML Rules & Dynamic Plugin Discovery ────────────────────────────────

@pytest.mark.asyncio
async def test_plugin_manager_loads_yaml_and_discovers_custom_plugin(tmp_path: Path) -> None:
    rules_dir = tmp_path / "rules"
    plugins_dir = tmp_path / "plugins"
    rules_dir.mkdir()
    plugins_dir.mkdir()

    (rules_dir / "custom_platforms.yaml").write_text(
        "platforms:\n  CustomForge:\n    url: 'https://forge.example/{username}'\n    cat: 'Özel'\n",
        encoding="utf-8",
    )
    (plugins_dir / "hello_plugin.py").write_text(
        'PLUGIN_META = {"name": "hello_plugin", "version": "1.0", "target_type": "domain", "description": "Test"}\n'
        'async def run(target: str, **kwargs):\n'
        '    return {"echo": target, "ok": True}\n',
        encoding="utf-8",
    )

    pm = PluginManager(rules_dir=rules_dir, plugins_dir=plugins_dir)
    platforms = pm.load_platforms()
    assert "CustomForge" in platforms

    discovered = pm.discover_plugins()
    assert "hello_plugin" in discovered
    out = await pm.run_plugin("hello_plugin", "example.com")
    assert out == {"echo": "example.com", "ok": True}
