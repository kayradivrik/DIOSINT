"""
core/demo_engine.py — Tek Komutluk Çevrimdışı Demo (diosint demo)
=================================================================
Hiçbir API anahtarı, dış ağ isteği veya gerçek hedef gerektirmeden
RFC 2606 (`acme-demo.example`) ve RFC 5737 (`203.0.113.42`) örnek
verileriyle DIOSINT'in tüm çekirdek yeteneklerini gösterir:
1. İki zaman noktalı SQLite tarama geçmişi (Baseline + Current)
2. Tam Evidence Ledger (Kanıt İzi: DNS SPF TXT yanıtı, SSL X.509, crt.sh/OTX, GitHub pivot)
3. Canlı --diff değişiklik raporu (yeni subdomain, değişen SSL, yeni source map, takeover sinyali)
4. Yönetici HTML Raporu + STIX 2.1 + MISP JSON + GraphML dışa aktarımları
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from rich.panel import Panel
from rich.table import Table

from config import console
from core.confidence import evaluate_confidence
from core.database import DiosintDatabase, db as global_db
from core.diff_engine import compare_scans, display_diff_report
from core.models import Edge, Entity, EvidenceRecord, Finding, ScanSession
from core.normalizer import build_scan_session
from utils.exporters import export_session
from utils.i18n import t
from utils.output_handler import save_report


def _build_demo_baseline() -> ScanSession:
    raw_v1 = {
        "url": "https://acme-demo.example",
        "domain": "acme-demo.example",
        "status_code": 200,
        "title": "ACME Cloud Portal (Demo)",
        "ssl_cert": {
            "valid": True,
            "issuer": "Let's Encrypt R3",
            "subject": "acme-demo.example",
            "expires": "Jun 01 12:00:00 2026 GMT",
            "tls_version": "TLSv1.2",
        },
        "security_headers": {"grade": "C", "score": 33, "details": {"HSTS": True, "CSP": False}},
        "dns_security": {
            "spf": "v=spf1 include:_spf.acme-demo.example ~all",
            "dmarc": "v=DMARC1; p=none; rua=mailto:dmarc@acme-demo.example",
            "mx": ["mx1.acme-demo.example"],
        },
        "technologies": {"Frontend": ["React"], "Web Server": ["nginx/1.24"], "CDN/Proxy": ["Cloudflare"]},
        "emails": ["security@acme-demo.example"],
        "source_maps": [],
    }
    session = build_scan_session("web_recon", "https://acme-demo.example", raw_v1)
    session.timestamp = "2026-11-24T09:00:00+00:00"
    session.add_entity(
        Entity(
            "subdomain",
            "api.acme-demo.example",
            attributes={"sources": ["crt.sh", "hackertarget"], "ips": ["203.0.113.42"]},
            confidence=evaluate_confidence("multi_source_passive", corroborating_sources=2),
            source="crt.sh,hackertarget",
            evidence=[
                EvidenceRecord(
                    source="crt.sh + HackerTarget",
                    method="passive_ct_and_dns",
                    query_target="acme-demo.example",
                    collected_at=session.timestamp,
                    raw_data={"crt_sh_id": 9823411, "name_value": "api.acme-demo.example", "a_record": "203.0.113.42"},
                    confidence_reason="İki bağımsız pasif kaynak ve DNS A kaydı doğrulaması",
                )
            ],
        )
    )
    session.add_edge(
        Edge(
            "domain",
            "acme-demo.example",
            "subdomain",
            "api.acme-demo.example",
            "HAS_SUBDOMAIN",
            evaluate_confidence("multi_source_passive", corroborating_sources=2),
            source="subdomain_recon",
            evidence=[
                EvidenceRecord(
                    source="crt.sh",
                    method="ct_log_san_extraction",
                    query_target="acme-demo.example",
                    collected_at=session.timestamp,
                    raw_data={"san": "DNS:api.acme-demo.example"},
                    confidence_reason="X.509 Certificate Transparency SAN kaydı",
                )
            ],
        )
    )
    return session


def _build_demo_current() -> ScanSession:
    raw_v2 = {
        "url": "https://acme-demo.example",
        "domain": "acme-demo.example",
        "status_code": 200,
        "title": "ACME Cloud Portal (Demo)",
        "ssl_cert": {
            "valid": True,
            "issuer": "DigiCert Global G2",
            "subject": "acme-demo.example",
            "expires": "Dec 31 23:59:59 2027 GMT",
            "tls_version": "TLSv1.3",
        },
        "security_headers": {"grade": "A", "score": 83, "details": {"HSTS": True, "CSP": True}},
        "dns_security": {
            "spf": "v=spf1 include:_spf.acme-demo.example -all",
            "dmarc": "v=DMARC1; p=reject; rua=mailto:dmarc@acme-demo.example",
            "mx": ["mx1.acme-demo.example"],
        },
        "technologies": {"Frontend": ["Next.js"], "Web Server": ["nginx/1.26"], "CDN/Proxy": ["Cloudflare"]},
        "emails": ["security@acme-demo.example", "devops@acme-demo.example"],
        "source_maps": [
            {
                "map_url": "https://acme-demo.example/_next/static/app.js.map",
                "status_code": 200,
                "accessible": True,
                "valid_sourcemap": True,
            }
        ],
    }
    session = build_scan_session("web_recon", "https://acme-demo.example", raw_v2)
    session.timestamp = "2026-12-01T12:00:00+00:00"

    # Subdomains + IP + GEOINT + GitHub pivot korelasyonları (tam kanıt iziyle)
    sub_conf = evaluate_confidence("dns_direct", corroborating_sources=3)
    session.add_entity(
        Entity(
            "subdomain",
            "api.acme-demo.example",
            attributes={"sources": ["crt.sh", "hackertarget", "alienvault_otx"], "ips": ["203.0.113.42"]},
            confidence=sub_conf,
            source="crt.sh,hackertarget,alienvault_otx",
            evidence=[
                EvidenceRecord(
                    source="crt.sh + OTX + dns.google",
                    method="passive_ct_otx_doh",
                    query_target="api.acme-demo.example",
                    collected_at=session.timestamp,
                    raw_data={"A": ["203.0.113.42"], "sources": ["crt.sh", "hackertarget", "alienvault_otx"]},
                    confidence_reason="3 bağımsız pasif kaynak + canlı DoH A kaydı",
                )
            ],
        )
    )
    session.add_entity(
        Entity(
            "subdomain",
            "staging.acme-demo.example",
            attributes={"sources": ["wayback_cdx"], "cname": ["acme-old-docs.github.io"]},
            confidence=evaluate_confidence("passive_third_party"),
            source="wayback_cdx",
            evidence=[
                EvidenceRecord(
                    source="Wayback Machine CDX + dns.google",
                    method="wayback_cdx + doh_cname",
                    query_target="staging.acme-demo.example",
                    collected_at=session.timestamp,
                    raw_data={"CNAME": "acme-old-docs.github.io", "A_rcode": 3},
                    confidence_reason="Wayback arşiv URL'si ve NXDOMAIN dönen dangling CNAME",
                )
            ],
        )
    )
    session.add_entity(
        Entity(
            "ip",
            "203.0.113.42",
            attributes={"asn": "AS64512 ACME-DEMO-NET", "country": "Germany", "city": "Frankfurt", "cidr": "203.0.113.0/24"},
            confidence=evaluate_confidence("api_verified"),
            source="ipwho.is + rdap",
            evidence=[
                EvidenceRecord(
                    source="ipwho.is (HTTPS) + rdap.org",
                    method="https_ip_geo + rdap_ip",
                    query_target="203.0.113.42",
                    collected_at=session.timestamp,
                    raw_data={"cidr": "203.0.113.0/24", "asn": 64512, "city": "Frankfurt"},
                    confidence_reason="HTTPS IP-Geo ve RIR RDAP tahsis kaydı uyumlu",
                )
            ],
        )
    )
    session.add_entity(
        Entity(
            "coordinates",
            "50.1109,8.6821",
            attributes={"lat": 50.1109, "lon": 8.6821, "display_name": "Frankfurt am Main, Hesse, Germany"},
            confidence=evaluate_confidence("passive_third_party", reason="IP veri merkezi şehir düzeyi konumu"),
            source="nominatim",
        )
    )

    session.add_finding(
        Finding(
            category="takeover_signal",
            key="staging.acme-demo.example",
            value="GitHub Pages -> acme-old-docs.github.io (NXDOMAIN)",
            severity="high",
            confidence=evaluate_confidence("multi_source_passive", score_override=0.78, reason="Dangling CNAME -> NXDOMAIN"),
            source="passive_cname_check",
            evidence=[
                EvidenceRecord(
                    source="dns.google (DoH)",
                    method="passive_cname_dangling_check",
                    query_target="staging.acme-demo.example",
                    collected_at=session.timestamp,
                    raw_data={"CNAME": ["acme-old-docs.github.io"], "A": [], "Status": 3},
                    confidence_reason="CNAME GitHub Pages hedefine işaret ediyor ve A kaydı çözümlenmiyor",
                )
            ],
        )
    )

    session.add_edge(
        Edge("domain", "acme-demo.example", "subdomain", "api.acme-demo.example", "HAS_SUBDOMAIN", sub_conf, source="subdomain_recon")
    )
    session.add_edge(
        Edge("domain", "acme-demo.example", "subdomain", "staging.acme-demo.example", "HAS_SUBDOMAIN", evaluate_confidence("passive_third_party"), source="wayback_cdx")
    )
    session.add_edge(
        Edge(
            "subdomain",
            "api.acme-demo.example",
            "ip",
            "203.0.113.42",
            "RESOLVES_TO",
            evaluate_confidence("dns_direct"),
            source="dns_doh",
            evidence=[
                EvidenceRecord(
                    source="dns.google (DoH)",
                    method="dns_doh_a_query",
                    query_target="api.acme-demo.example",
                    collected_at=session.timestamp,
                    raw_data={"Question": "api.acme-demo.example A", "Answer": "203.0.113.42"},
                    confidence_reason="Doğrudan DNS A kaydı çözümlemesi",
                )
            ],
        )
    )
    session.add_edge(
        Edge(
            "ip",
            "203.0.113.42",
            "coordinates",
            "50.1109,8.6821",
            "LOCATED_AT",
            evaluate_confidence("passive_third_party"),
            source="geoint_pivot",
            evidence=[
                EvidenceRecord(
                    source="ipwho.is -> Nominatim",
                    method="pivot:ip_to_geoint",
                    query_target="50.1109,8.6821",
                    collected_at=session.timestamp,
                    raw_data={"lat": 50.1109, "lon": 8.6821, "address": "Frankfurt am Main, Germany"},
                    confidence_reason="IP coğrafi konumundan ters coğrafi kodlama korelasyonu",
                )
            ],
        )
    )
    return session


def run_offline_demo(
    *,
    database: Optional[DiosintDatabase] = None,
    output_dir: Optional[Path] = None,
    export_files: bool = True,
    display: bool = True,
) -> dict[str, Any]:
    """Tamamen çevrimdışı, API anahtarsız demo oturumlarını oluşturur, diff ve export üretir."""
    active_db = database if database is not None else global_db
    s_base = _build_demo_baseline()
    s_curr = _build_demo_current()

    active_db.save_scan(s_base)
    active_db.save_scan(s_curr)

    diff_rep = compare_scans(s_base, s_curr)
    exports: dict[str, str] = {}
    html_report_path: Optional[str] = None

    if export_files:
        html_p = save_report(
            s_curr.raw_result,
            "demo_web_recon",
            "acme-demo.example",
            fmt="both",
            scan_id=s_curr.scan_id,
            session=s_curr,
            diff_report=diff_rep,
            output_dir=output_dir,
        )
        html_report_path = str(html_p)
        exp_map = export_session(
            s_curr,
            ["stix", "misp", "graphml"],
            base_name=f"demo_acme_{s_curr.scan_id}",
            output_dir=output_dir,
        )
        exports = {k: str(v) for k, v in exp_map.items()}

    if display:
        console.print(Panel(t("demo_title"), border_style="cyan"))
        display_diff_report(diff_rep)

        ev_table = Table(title="Evidence Ledger (Kanıt İzi) — Örnek Kayıtlar", border_style="green")
        ev_table.add_column("Konu", style="cyan")
        ev_table.add_column("Kaynak / Yöntem", style="white")
        ev_table.add_column("Ham Kanıt Özeti", style="dim")
        for ev in s_curr.evidence_ledger()[:8]:
            ev_table.add_row(
                str(ev["subject"]),
                f"{ev['source']} ({ev['method']})",
                str(ev["raw_data"])[:90],
            )
        console.print(ev_table)

        if html_report_path:
            console.print(f"\n[bold green]Executive HTML Raporu:[/] {html_report_path}")
        for k, v in exports.items():
            console.print(f"[bold green]Dışa Aktarım ({k.upper()}):[/] {v}")
        console.print(
            f"\n[bold cyan]İpucu:[/] Demo grafiğini ve Kanıt İzini tarayıcıda görmek için [white]python main.py web[/white] çalıştırın.\n"
        )

    return {
        "baseline_scan_id": s_base.scan_id,
        "current_scan_id": s_curr.scan_id,
        "diff": diff_rep.to_dict(),
        "evidence_count": len(s_curr.evidence_ledger()),
        "html_report": html_report_path,
        "exports": exports,
    }
