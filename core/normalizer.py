"""
core/normalizer.py — Modül Çıktılarını Standart ScanSession Modeline Dönüştürür
================================================================================
Her OSINT modülünün ham çıktısını normalize edilmiş Entity, Finding, Edge ve
ConfidenceScore kayıtlarına çevirir; böylece SQLite veritabanı, --diff motoru,
NetworkX grafiği ve STIX/MISP/GraphML dışa aktarıcıları tek tip veriyle çalışır.
"""

from __future__ import annotations

from typing import Any

from core.confidence import evaluate_confidence
from core.models import ConfidenceScore, Edge, Entity, EvidenceRecord, Finding, ScanSession
from utils.validators import infer_target_type, is_valid_ip, sanitize_domain


def _conf_from_dict(raw: Any, fallback_evidence: str = "passive_third_party") -> ConfidenceScore:
    if isinstance(raw, ConfidenceScore):
        return raw
    if isinstance(raw, dict) and "level" in raw:
        return ConfidenceScore.from_dict(raw)
    return evaluate_confidence(fallback_evidence)


def build_scan_session(
    module: str,
    target: str,
    raw_result: Any,
    *,
    target_type: str | None = None,
) -> ScanSession:
    """Ham modül sonucundan tam normalize edilmiş ScanSession üretir."""
    inferred_type = target_type or infer_target_type(target)
    session = ScanSession(
        target=str(target),
        target_type=inferred_type,
        module=module,
        raw_result=raw_result,
    )

    mod = module.lower()
    if mod in ("username", "username_lookup"):
        _normalize_username(session, raw_result)
    elif mod in ("subdomains", "subdomain_recon"):
        _normalize_subdomains(session, raw_result)
    elif mod in ("ip", "ip_lookup"):
        _normalize_ip(session, raw_result)
    elif mod in ("email", "email_osint"):
        _normalize_email(session, raw_result)
    elif mod in ("web_recon", "scrape", "scraper"):
        _normalize_web_recon(session, raw_result)
    elif mod in ("exif", "exif_metadata", "forensics", "metadata"):
        _normalize_metadata(session, raw_result)
    elif mod == "geoint":
        _normalize_geoint(session, raw_result)
    elif mod == "darkweb":
        _normalize_darkweb(session, raw_result)
    elif mod in ("phone", "phone_lookup"):
        _normalize_phone(session, raw_result)
    elif mod == "shodan":
        _normalize_shodan(session, raw_result)
    elif mod in ("vt", "virustotal"):
        _normalize_virustotal(session, raw_result)
    elif mod in ("rdap", "whois"):
        _normalize_rdap(session, raw_result)
    elif mod in ("active", "active_recon"):
        _normalize_active_recon(session, raw_result)
    elif mod in ("waf", "waf_detector"):
        _normalize_waf(session, raw_result)
    elif mod in ("tech", "tech_fingerprint"):
        _normalize_tech(session, raw_result)
    elif mod in ("takeover", "takeover_check"):
        _normalize_takeover(session, raw_result)
    elif mod in ("cve", "cve_intel"):
        _normalize_cve(session, raw_result)
    elif mod in ("asn", "asn_bgp"):
        _normalize_asn_bgp(session, raw_result)
    elif mod in ("file_forensics", "dfir"):
        _normalize_file_forensics(session, raw_result)
    elif mod in ("token", "token_audit"):
        _normalize_token_audit(session, raw_result)
    else:
        _normalize_generic(session, raw_result)

    _populate_evidence_ledger(session)

    session.summary = {
        "entities_count": len(session.entities),
        "findings_count": len(session.findings),
        "edges_count": len(session.edges),
        "evidence_count": len(session.evidence_ledger()),
    }
    return session


def _populate_evidence_ledger(session: ScanSession) -> None:
    """
    Oturumdaki her varlık, bulgu ve ilişki kenarı için eksik olan
    EvidenceRecord (Kanıt İzi) kayıtlarını ham kaynak verisiyle doldurur.
    """
    method_by_module = {
        "username": "http_profile_probe + github_public_api",
        "subdomains": "passive_ct_otx_wayback_hackertarget + dns_doh",
        "web_recon": "passive_http_tls_dns_doh_inspection",
        "ip": "https_geolocation_ipwhois + ptr_dns + rdap_ip",
        "email": "rfc5322 + dns_doh_mx + hibp_api + service_existence",
        "rdap": "rdap_json_registry_query",
        "exif": "embedded_exif_and_ooxml_pdf_metadata",
        "geoint": "osm_nominatim_reverse_geocode",
        "darkweb": "ahmia_onion_passive_index",
        "phone": "e164_prefix_and_carrier_table",
        "active_recon": "authorized_active_http_tcp_tls_probe",
        "waf": "passive_http_header_cookie_waf_fingerprint",
        "tech": "passive_wappalyzer_html_header_fingerprint",
        "takeover": "passive_doh_cname_and_cloud_fingerprint",
        "cve": "nvd_api_v2_and_cisa_kev_correlation",
        "asn": "ripestat_bgp_and_hackertarget_reverse_ip",
        "file_forensics": "offline_dfir_hash_entropy_magic_iocs",
        "token": "offline_jwt_and_cookie_security_audit",
    }
    default_method = method_by_module.get(session.module.split(":")[0], f"module:{session.module}")

    # Web Recon'da SPF/DMARC/MX kayıtları için açık DNS TXT kanıt bulguları ekle
    if session.module in ("web_recon", "scrape", "scraper") and isinstance(session.raw_result, dict):
        dns_sec = session.raw_result.get("dns_security") or {}
        dom = session.raw_result.get("domain") or session.target
        for rec_key, label, dns_type in (
            ("spf", "SPF", "TXT"),
            ("dmarc", "DMARC", "TXT (_dmarc)"),
            ("mx", "MX", "MX"),
        ):
            val = dns_sec.get(rec_key)
            if val and val != "Yok":
                conf = evaluate_confidence("dns_direct", reason=f"Google DoH {dns_type} DNS yanıtından doğrulandı")
                ev = EvidenceRecord(
                    source="dns.google (DoH)",
                    method=f"dns_doh_{rec_key}",
                    query_target=f"_dmarc.{dom}" if rec_key == "dmarc" else dom,
                    collected_at=session.timestamp,
                    raw_data={"record_type": dns_type, "answer": val},
                    confidence_reason=conf.reason,
                )
                session.add_finding(
                    Finding(
                        category="dns_security",
                        key=f"{dom}:{label}",
                        value=val,
                        severity="info",
                        confidence=conf,
                        source="dns_doh",
                        evidence=[ev],
                    )
                )

    for ent in session.entities:
        if not ent.evidence:
            ent.evidence.append(
                EvidenceRecord(
                    source=ent.source,
                    method=default_method,
                    query_target=session.target,
                    collected_at=session.timestamp,
                    raw_data={"entity_type": ent.entity_type, "value": ent.value, "attributes": ent.attributes},
                    confidence_reason=ent.confidence.reason,
                )
            )

    for fnd in session.findings:
        if not fnd.evidence:
            fnd.evidence.append(
                EvidenceRecord(
                    source=fnd.source,
                    method=f"{default_method} -> {fnd.category}",
                    query_target=fnd.key,
                    collected_at=session.timestamp,
                    raw_data={"value": fnd.value, "details": fnd.details},
                    confidence_reason=fnd.confidence.reason,
                )
            )

    for edge in session.edges:
        if not edge.evidence:
            edge.evidence.append(
                EvidenceRecord(
                    source=edge.source,
                    method=f"correlation:{edge.edge_type}",
                    query_target=f"{edge.source_value} -> {edge.target_value}",
                    collected_at=session.timestamp,
                    raw_data={
                        "from": f"{edge.source_type}:{edge.source_value}",
                        "relation": edge.edge_type,
                        "to": f"{edge.target_type}:{edge.target_value}",
                        "attributes": edge.attributes,
                    },
                    confidence_reason=edge.confidence.reason,
                )
            )


def _normalize_username(session: ScanSession, raw: Any) -> None:
    root = Entity(
        entity_type="username",
        value=session.target,
        confidence=evaluate_confidence("api_verified", reason="Tarama başlangıç kullanıcı adı"),
        source="username_lookup",
    )
    session.add_entity(root)

    items = raw if isinstance(raw, list) else []
    for item in items:
        if not isinstance(item, dict):
            # PlatformResult dataclass desteği
            found = getattr(item, "found", False)
            if not found:
                continue
            item = {
                "platform": getattr(item, "platform", ""),
                "category": getattr(item, "category", ""),
                "value": getattr(item, "url", ""),
                "status_code": getattr(item, "status_code", None),
                "metadata": getattr(item, "metadata", {}) or {},
                "confidence": getattr(item, "confidence", None),
            }
        elif not item.get("found", True):
            continue

        url = item.get("value") or item.get("url") or ""
        platform = item.get("platform", "Unknown")
        if not url:
            continue

        meta = dict(item.get("metadata") or {})
        conf = _conf_from_dict(item.get("confidence"), "content_match")

        profile_ent = Entity(
            entity_type="profile",
            value=url,
            attributes={
                "platform": platform,
                "category": item.get("category", ""),
                "status_code": item.get("status_code"),
                **{k: v for k, v in meta.items() if v is not None},
            },
            confidence=conf,
            source=f"username:{platform}",
        )
        session.add_entity(profile_ent)
        session.add_edge(
            Edge(
                source_type="username",
                source_value=session.target,
                target_type="profile",
                target_value=url,
                edge_type="HAS_PROFILE",
                confidence=conf,
                source=f"username:{platform}",
                attributes={"platform": platform},
            )
        )

        # GitHub metadata'sından e-posta / blog / twitter çıkarımı
        for gh_email in meta.get("emails", []) or []:
            email_conf = evaluate_confidence(
                "api_verified",
                reason="GitHub açık profil veya commit kayıtlarından çıkarıldı",
            )
            session.add_entity(
                Entity(
                    entity_type="email",
                    value=gh_email,
                    attributes={"discovered_via": "github_metadata"},
                    confidence=email_conf,
                    source="username:GitHub",
                )
            )
            session.add_edge(
                Edge(
                    source_type="username",
                    source_value=session.target,
                    target_type="email",
                    target_value=gh_email,
                    edge_type="HAS_EMAIL",
                    confidence=email_conf,
                    source="username:GitHub",
                )
            )

        blog = meta.get("blog")
        if isinstance(blog, str) and blog.strip():
            blog_domain = sanitize_domain(blog)
            if blog_domain and "." in blog_domain:
                blog_conf = evaluate_confidence("api_verified", reason="GitHub profil blog bağlantısı")
                session.add_entity(
                    Entity(
                        entity_type="domain",
                        value=blog_domain,
                        attributes={"url": blog},
                        confidence=blog_conf,
                        source="username:GitHub",
                    )
                )
                session.add_edge(
                    Edge(
                        source_type="username",
                        source_value=session.target,
                        target_type="domain",
                        target_value=blog_domain,
                        edge_type="LINKED_DOMAIN",
                        confidence=blog_conf,
                        source="username:GitHub",
                    )
                )


def _normalize_subdomains(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    domain = raw.get("domain") or sanitize_domain(session.target)
    session.target_type = "domain"
    root = Entity(
        entity_type="domain",
        value=domain,
        attributes={"dns_records": raw.get("dns_records", {})},
        confidence=evaluate_confidence("dns_direct", reason="Hedef kök alan adı"),
        source="subdomain_recon",
    )
    session.add_entity(root)

    details_map: dict[str, dict[str, Any]] = {}
    for entry in raw.get("subdomain_details", []) or []:
        if isinstance(entry, dict) and entry.get("subdomain"):
            details_map[entry["subdomain"].lower()] = entry

    for sub in raw.get("subdomains", []) or []:
        detail = details_map.get(sub.lower(), {})
        sources = detail.get("sources", [])
        conf = _conf_from_dict(
            detail.get("confidence"),
            "multi_source_passive" if len(sources) > 1 else "passive_ct_log",
        )
        dns_info = detail.get("dns", {})
        attrs = {
            "sources": sources,
            "ips": dns_info.get("A", []) + dns_info.get("AAAA", []),
            "cname": dns_info.get("CNAME", []),
        }
        session.add_entity(
            Entity(
                entity_type="subdomain",
                value=sub,
                attributes=attrs,
                confidence=conf,
                source=",".join(sources) if sources else "subdomain_recon",
            )
        )
        if sub.lower() != domain.lower():
            session.add_edge(
                Edge(
                    source_type="domain",
                    source_value=domain,
                    target_type="subdomain",
                    target_value=sub,
                    edge_type="HAS_SUBDOMAIN",
                    confidence=conf,
                    source="subdomain_recon",
                )
            )
        for ip_val in attrs["ips"]:
            if is_valid_ip(ip_val):
                ip_conf = evaluate_confidence("dns_direct", reason=f"{sub} A/AAAA kaydı")
                session.add_entity(
                    Entity(entity_type="ip", value=ip_val, confidence=ip_conf, source="dns_doh")
                )
                session.add_edge(
                    Edge(
                        source_type="subdomain",
                        source_value=sub,
                        target_type="ip",
                        target_value=ip_val,
                        edge_type="RESOLVES_TO",
                        confidence=ip_conf,
                        source="dns_doh",
                    )
                )

    # Kök DNS kayıtları (A, AAAA, MX, NS, TXT, CNAME)
    dns_recs = raw.get("dns_records", {}) or {}
    for rtype, vals in dns_recs.items():
        if vals:
            session.add_finding(
                Finding(
                    category="dns_record",
                    key=f"{domain}:{rtype}",
                    value=vals,
                    severity="info",
                    confidence=evaluate_confidence("dns_direct"),
                    source="dns_doh",
                )
            )
            if rtype in ("A", "AAAA"):
                for ip_val in vals:
                    if is_valid_ip(ip_val):
                        ip_conf = evaluate_confidence("dns_direct", reason=f"{domain} {rtype} kaydı")
                        session.add_entity(
                            Entity(entity_type="ip", value=ip_val, confidence=ip_conf, source="dns_doh")
                        )
                        session.add_edge(
                            Edge(
                                source_type="domain",
                                source_value=domain,
                                target_type="ip",
                                target_value=ip_val,
                                edge_type="RESOLVES_TO",
                                confidence=ip_conf,
                                source="dns_doh",
                            )
                        )

    # Pasif CNAME dangling / subdomain takeover sinyalleri
    for sig in raw.get("takeover_signals", []) or []:
        sig_conf = _conf_from_dict(sig.get("confidence"), "heuristic_signal")
        session.add_finding(
            Finding(
                category="takeover_signal",
                key=sig.get("subdomain", domain),
                value=f"{sig.get('provider')} -> {sig.get('cname')}",
                severity=sig.get("risk", "medium"),
                confidence=sig_conf,
                source="passive_cname_check",
                details=sig,
            )
        )


def _normalize_ip(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    query_ip = raw.get("query_ip") or raw.get("ip") or session.target
    geo = raw.get("geolocation", {}) or {}
    conf = _conf_from_dict(raw.get("confidence"), "api_verified")

    ip_attrs = {
        "country": geo.get("country"),
        "country_code": geo.get("countryCode") or geo.get("country_code"),
        "city": geo.get("city"),
        "isp": geo.get("isp"),
        "org": geo.get("org"),
        "asn": geo.get("as"),
        "proxy": geo.get("proxy"),
        "hosting": geo.get("hosting"),
        "reverse_dns": raw.get("reverse_dns"),
    }
    session.add_entity(
        Entity(entity_type="ip", value=query_ip, attributes=ip_attrs, confidence=conf, source="ip_lookup")
    )

    if raw.get("is_domain") and session.target.lower() != query_ip.lower():
        session.add_entity(
            Entity(
                entity_type="domain",
                value=session.target,
                confidence=evaluate_confidence("dns_direct"),
                source="ip_lookup",
            )
        )
        session.add_edge(
            Edge(
                source_type="domain",
                source_value=session.target,
                target_type="ip",
                target_value=query_ip,
                edge_type="RESOLVES_TO",
                confidence=evaluate_confidence("dns_direct"),
                source="ip_lookup",
            )
        )

    for resolved in raw.get("resolved_ips", []) or []:
        if is_valid_ip(resolved) and resolved != query_ip:
            session.add_entity(
                Entity(entity_type="ip", value=resolved, confidence=evaluate_confidence("dns_direct"), source="ip_lookup")
            )
            if raw.get("is_domain"):
                session.add_edge(
                    Edge(
                        source_type="domain",
                        source_value=session.target,
                        target_type="ip",
                        target_value=resolved,
                        edge_type="RESOLVES_TO",
                        confidence=evaluate_confidence("dns_direct"),
                        source="ip_lookup",
                    )
                )

    rev_dns = raw.get("reverse_dns")
    if rev_dns and rev_dns not in ("None", "-") and not str(rev_dns).startswith("Error"):
        ptr_conf = evaluate_confidence("dns_direct", reason="PTR Ters DNS kaydı")
        session.add_entity(
            Entity(entity_type="domain", value=str(rev_dns), confidence=ptr_conf, source="ptr_dns")
        )
        session.add_edge(
            Edge(
                source_type="ip",
                source_value=query_ip,
                target_type="domain",
                target_value=str(rev_dns),
                edge_type="REVERSE_DNS",
                confidence=ptr_conf,
                source="ptr_dns",
            )
        )

    if geo.get("lat") is not None and geo.get("lon") is not None:
        coord_val = f"{geo['lat']},{geo['lon']}"
        loc_conf = evaluate_confidence("passive_third_party", reason="IP coğrafi konum tahmini (ISP/şehir düzeyi)")
        session.add_entity(
            Entity(
                entity_type="coordinates",
                value=coord_val,
                attributes={"lat": geo["lat"], "lon": geo["lon"], "city": geo.get("city"), "country": geo.get("country")},
                confidence=loc_conf,
                source="ip_api",
            )
        )
        session.add_edge(
            Edge(
                source_type="ip",
                source_value=query_ip,
                target_type="coordinates",
                target_value=coord_val,
                edge_type="LOCATED_AT",
                confidence=loc_conf,
                source="ip_api",
            )
        )

    session.add_finding(
        Finding(
            category="ip_intel",
            key=query_ip,
            value={k: v for k, v in ip_attrs.items() if v is not None},
            severity="medium" if geo.get("proxy") else "info",
            confidence=conf,
            source="ip_lookup",
        )
    )


def _normalize_email(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict) or raw.get("error"):
        return
    email = raw.get("email", session.target)
    domain = raw.get("domain", "")
    session.target_type = "email"

    email_conf = evaluate_confidence("api_verified", reason="RFC 5322 doğrulandı")
    session.add_entity(
        Entity(
            entity_type="email",
            value=email,
            attributes={
                "provider": raw.get("provider"),
                "mx_record_exists": raw.get("mx_record_exists"),
                "mx_records": raw.get("mx_records", []),
                "breach_count": raw.get("breach_count", 0),
                "registered_count": raw.get("registered_count", 0),
            },
            confidence=email_conf,
            source="email_osint",
        )
    )

    if domain:
        dom_conf = evaluate_confidence("dns_direct" if raw.get("mx_record_exists") else "passive_third_party")
        session.add_entity(Entity(entity_type="domain", value=domain, confidence=dom_conf, source="email_osint"))
        session.add_edge(
            Edge(
                source_type="email",
                source_value=email,
                target_type="domain",
                target_value=domain,
                edge_type="BELONGS_TO_DOMAIN",
                confidence=dom_conf,
                source="email_osint",
            )
        )

    for srv_name, srv_info in (raw.get("registered_services") or {}).items():
        if isinstance(srv_info, dict) and srv_info.get("registered"):
            srv_conf = _conf_from_dict(srv_info.get("confidence"), "content_match")
            val = f"{srv_name}:{email}"
            session.add_entity(
                Entity(
                    entity_type="service_account",
                    value=val,
                    attributes={"service": srv_name, "details": srv_info.get("details", "")},
                    confidence=srv_conf,
                    source=f"email:{srv_name}",
                )
            )
            session.add_edge(
                Edge(
                    source_type="email",
                    source_value=email,
                    target_type="service_account",
                    target_value=val,
                    edge_type="REGISTERED_ON",
                    confidence=srv_conf,
                    source=f"email:{srv_name}",
                )
            )

    for breach in raw.get("breaches", []) or []:
        if isinstance(breach, dict) and "Name" in breach:
            session.add_finding(
                Finding(
                    category="data_breach",
                    key=breach["Name"],
                    value=breach.get("BreachDate", ""),
                    severity="high",
                    confidence=evaluate_confidence("breach_api"),
                    source="hibp",
                    details={"data_classes": breach.get("DataClasses", [])},
                )
            )


def _normalize_web_recon(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    domain = raw.get("domain") or sanitize_domain(session.target)
    url = raw.get("url") or session.target
    session.target_type = "url"

    ssl_cert = raw.get("ssl_cert", {}) or {}
    dns_sec = raw.get("dns_security", {}) or {}
    sec_hdrs = raw.get("security_headers", {}) or {}

    session.add_entity(
        Entity(
            entity_type="domain",
            value=domain,
            attributes={
                "url": url,
                "status_code": raw.get("status_code"),
                "title": raw.get("title"),
                "security_grade": sec_hdrs.get("grade"),
                "security_score": sec_hdrs.get("score"),
                "ssl_issuer": ssl_cert.get("issuer"),
                "ssl_expires": ssl_cert.get("expires"),
                "ssl_tls_version": ssl_cert.get("tls_version"),
                "spf": dns_sec.get("spf"),
                "dmarc": dns_sec.get("dmarc"),
            },
            confidence=evaluate_confidence("api_verified", reason="Doğrudan pasif HTTP/TLS incelemesi"),
            source="web_recon",
        )
    )

    if ssl_cert:
        session.add_finding(
            Finding(
                category="ssl_certificate",
                key=domain,
                value={
                    "valid": ssl_cert.get("valid"),
                    "issuer": ssl_cert.get("issuer"),
                    "subject": ssl_cert.get("subject"),
                    "expires": ssl_cert.get("expires"),
                    "tls_version": ssl_cert.get("tls_version"),
                },
                severity="info" if ssl_cert.get("valid") else "high",
                confidence=evaluate_confidence("ssl_peer_cert"),
                source="ssl_inspect",
            )
        )

    if sec_hdrs:
        session.add_finding(
            Finding(
                category="security_headers",
                key=domain,
                value={"grade": sec_hdrs.get("grade"), "score": sec_hdrs.get("score")},
                severity="low" if (sec_hdrs.get("score") or 0) < 50 else "info",
                confidence=evaluate_confidence("api_verified", reason="HTTP yanıt başlıkları"),
                source="web_recon",
                details=sec_hdrs.get("details", {}),
            )
        )

    for cat, techs in (raw.get("technologies") or {}).items():
        for tech in techs:
            session.add_finding(
                Finding(
                    category="technology",
                    key=f"{cat}:{tech}",
                    value=tech,
                    severity="info",
                    confidence=evaluate_confidence("html_signature"),
                    source="web_recon",
                )
            )

    for audit_name, audit_val in (raw.get("security_audits") or {}).items():
        if isinstance(audit_val, dict):
            st = audit_val.get("status", "info")
            sev = "critical" if st == "critical" else "medium" if st == "warn" else "info"
            session.add_finding(
                Finding(
                    category="security_audit",
                    key=audit_name,
                    value=audit_val.get("details", ""),
                    severity=sev,
                    confidence=evaluate_confidence("content_match"),
                    source="web_recon",
                    details=audit_val,
                )
            )

    for smap in raw.get("source_maps", []) or []:
        if isinstance(smap, dict) and smap.get("accessible"):
            session.add_finding(
                Finding(
                    category="source_map",
                    key=smap.get("map_url", ""),
                    value=f"HTTP {smap.get('status_code')}",
                    severity="medium",
                    confidence=evaluate_confidence("content_match", reason="Erişilebilir .map kaynak haritası"),
                    source="web_recon",
                    details=smap,
                )
            )

    for email in raw.get("emails", []) or []:
        e_conf = evaluate_confidence("content_match", reason="Web sayfası HTML içeriğinden çıkarıldı")
        session.add_entity(Entity(entity_type="email", value=email, confidence=e_conf, source="web_recon"))
        session.add_edge(
            Edge(
                source_type="domain",
                source_value=domain,
                target_type="email",
                target_value=email,
                edge_type="MENTIONS_EMAIL",
                confidence=e_conf,
                source="web_recon",
            )
        )


def _normalize_metadata(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict) or raw.get("error"):
        return
    fname = raw.get("file_name", session.target)
    session.target_type = "file"
    conf = evaluate_confidence("embedded_metadata")

    session.add_entity(
        Entity(
            entity_type="file",
            value=fname,
            attributes={
                "file_type": raw.get("file_type", raw.get("format", "unknown")),
                "file_size_kb": raw.get("file_size_kb"),
                "metadata": raw.get("metadata", {}),
            },
            confidence=conf,
            source="metadata_extractor",
        )
    )

    for k, v in (raw.get("metadata") or {}).items():
        session.add_finding(
            Finding(
                category="file_metadata",
                key=str(k),
                value=v,
                severity="info",
                confidence=conf,
                source="metadata_extractor",
            )
        )

    gps = raw.get("gps") or {}
    if gps.get("latitude") is not None and gps.get("longitude") is not None:
        coord = f"{gps['latitude']},{gps['longitude']}"
        session.add_entity(
            Entity(
                entity_type="coordinates",
                value=coord,
                attributes=gps,
                confidence=conf,
                source="exif_gps",
            )
        )
        session.add_edge(
            Edge(
                source_type="file",
                source_value=fname,
                target_type="coordinates",
                target_value=coord,
                edge_type="CAPTURED_AT",
                confidence=conf,
                source="exif_gps",
            )
        )

    for em in raw.get("extracted_emails", []) or []:
        session.add_entity(Entity(entity_type="email", value=em, confidence=conf, source="document_metadata"))
        session.add_edge(
            Edge(
                source_type="file",
                source_value=fname,
                target_type="email",
                target_value=em,
                edge_type="AUTHORED_BY",
                confidence=conf,
                source="document_metadata",
            )
        )


def _normalize_geoint(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict) or not raw:
        return
    session.target_type = "coordinates"
    conf = evaluate_confidence("api_verified", reason="OpenStreetMap Nominatim ters coğrafi kodlama")
    session.add_entity(
        Entity(
            entity_type="coordinates",
            value=session.target,
            attributes={"display_name": raw.get("display_name"), "address": raw.get("address", {})},
            confidence=conf,
            source="nominatim",
        )
    )
    if raw.get("display_name"):
        session.add_entity(
            Entity(
                entity_type="location",
                value=raw["display_name"],
                attributes=raw.get("address", {}),
                confidence=conf,
                source="nominatim",
            )
        )
        session.add_edge(
            Edge(
                source_type="coordinates",
                source_value=session.target,
                target_type="location",
                target_value=raw["display_name"],
                edge_type="RESOLVES_TO_ADDRESS",
                confidence=conf,
                source="nominatim",
            )
        )


def _normalize_darkweb(session: ScanSession, raw: Any) -> None:
    items = raw if isinstance(raw, list) else []
    conf = evaluate_confidence("darkweb_index")
    session.add_entity(
        Entity(entity_type="keyword", value=session.target, confidence=conf, source="darkweb")
    )
    for item in items:
        if isinstance(item, dict) and item.get("url"):
            session.add_entity(
                Entity(
                    entity_type="onion_url",
                    value=item["url"],
                    attributes={"title": item.get("title", ""), "snippet": item.get("snippet", "")},
                    confidence=conf,
                    source="ahmia",
                )
            )
            session.add_edge(
                Edge(
                    source_type="keyword",
                    source_value=session.target,
                    target_type="onion_url",
                    target_value=item["url"],
                    edge_type="MENTIONED_ON",
                    confidence=conf,
                    source="ahmia",
                )
            )


def _normalize_phone(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    session.target_type = "phone"
    conf = evaluate_confidence("content_match", reason="Uluslararası telefon öneki doğrulaması")
    session.add_entity(
        Entity(
            entity_type="phone",
            value=raw.get("value", session.target),
            attributes=raw.get("context", {}),
            confidence=conf,
            source="phone_lookup",
        )
    )


def _normalize_shodan(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("api_verified", reason="Shodan API yanıtı")
    for item in raw.get("results", []) or []:
        ip = item.get("ip")
        if ip:
            session.add_entity(
                Entity(
                    entity_type="ip",
                    value=ip,
                    attributes={"port": item.get("port"), "org": item.get("org"), "product": item.get("product")},
                    confidence=conf,
                    source="shodan",
                )
            )
            for cve in item.get("vulns", []) or []:
                session.add_finding(
                    Finding(
                        category="vulnerability",
                        key=f"{ip}:{cve}",
                        value=cve,
                        severity="high",
                        confidence=conf,
                        source="shodan",
                    )
                )


def _normalize_virustotal(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict) or raw.get("error"):
        return
    conf = evaluate_confidence("api_verified", reason="VirusTotal v3 API")
    malicious = int(raw.get("malicious", 0))
    session.add_entity(
        Entity(
            entity_type=raw.get("type", session.target_type),
            value=raw.get("target", session.target),
            attributes={"malicious": malicious, "suspicious": raw.get("suspicious", 0), "reputation": raw.get("reputation", 0)},
            confidence=conf,
            source="virustotal",
        )
    )
    session.add_finding(
        Finding(
            category="reputation",
            key=raw.get("target", session.target),
            value={"malicious": malicious, "suspicious": raw.get("suspicious", 0)},
            severity="critical" if malicious > 0 else "info",
            confidence=conf,
            source="virustotal",
        )
    )


def _normalize_rdap(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict) or raw.get("error"):
        return
    rdap_type = raw.get("rdap_type", "domain")
    target_val = raw.get("target", session.target)
    session.target_type = "ip" if rdap_type == "ip" else "domain"
    conf = _conf_from_dict(raw.get("confidence"), "api_verified")

    if rdap_type == "ip":
        session.add_entity(
            Entity(
                entity_type="ip",
                value=target_val,
                attributes={
                    "network_name": raw.get("network_name"),
                    "cidrs": raw.get("cidrs", []),
                    "organization": raw.get("organization"),
                    "country": raw.get("country"),
                },
                confidence=conf,
                source="rdap",
            )
        )
        session.add_finding(
            Finding(
                category="rdap_ip",
                key=target_val,
                value={"cidrs": raw.get("cidrs", []), "network": raw.get("network_name"), "org": raw.get("organization")},
                severity="info",
                confidence=conf,
                source="rdap",
            )
        )
        return

    session.add_entity(
        Entity(
            entity_type="domain",
            value=target_val,
            attributes={
                "registrar": raw.get("registrar"),
                "created_date": raw.get("created_date"),
                "expires_date": raw.get("expires_date"),
                "domain_age_days": raw.get("domain_age_days"),
                "dnssec_signed": raw.get("dnssec_signed"),
                "nameservers": raw.get("nameservers", []),
            },
            confidence=conf,
            source="rdap",
        )
    )
    session.add_finding(
        Finding(
            category="rdap_registration",
            key=target_val,
            value={
                "registrar": raw.get("registrar"),
                "created_date": raw.get("created_date"),
                "expires_date": raw.get("expires_date"),
                "dnssec_signed": raw.get("dnssec_signed"),
                "nameservers": raw.get("nameservers", []),
            },
            severity="info",
            confidence=conf,
            source="rdap",
        )
    )
    for ns in raw.get("nameservers", []) or []:
        session.add_entity(Entity(entity_type="domain", value=ns, attributes={"role": "nameserver"}, confidence=conf, source="rdap"))
        session.add_edge(
            Edge("domain", target_val, "domain", ns, "USES_NAMESERVER", conf, source="rdap")
        )
    if raw.get("abuse_email"):
        session.add_entity(Entity(entity_type="email", value=raw["abuse_email"], attributes={"role": "abuse_contact"}, confidence=conf, source="rdap"))
        session.add_edge(
            Edge("domain", target_val, "email", raw["abuse_email"], "ABUSE_CONTACT", conf, source="rdap")
        )
    for sig in raw.get("risk_signals", []) or []:
        session.add_finding(
            Finding(
                category="rdap_risk",
                key=target_val,
                value=sig,
                severity="medium",
                confidence=evaluate_confidence("api_verified", reason="RDAP kayıt tarihinden hesaplandı"),
                source="rdap",
            )
        )


def _normalize_active_recon(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    host = raw.get("host") or session.target
    is_ip = bool(raw.get("is_ip"))
    root_type = "ip" if is_ip else "domain"
    session.target_type = root_type
    conf = _conf_from_dict(raw.get("confidence"), "api_verified")

    session.add_entity(
        Entity(
            entity_type=root_type,
            value=host,
            attributes={
                "mode": "active_authorized",
                "resolved_ips": raw.get("resolved_ips", []),
                "wildcard_dns": (raw.get("wildcard_dns") or {}).get("wildcard_detected", False),
                "open_ports_count": raw.get("open_ports_count", 0),
                "alive_http_count": raw.get("alive_http_count", 0),
            },
            confidence=conf,
            source="active_recon",
        )
    )

    for ip_val in raw.get("resolved_ips", []) or []:
        if is_valid_ip(ip_val) and ip_val != host:
            ip_conf = evaluate_confidence("dns_direct", reason="Aktif canlı DNS çözümlemesi")
            session.add_entity(Entity("ip", ip_val, confidence=ip_conf, source="active_dns"))
            session.add_edge(Edge(root_type, host, "ip", ip_val, "RESOLVES_TO", ip_conf, source="active_dns"))

    for port_item in raw.get("open_ports", []) or []:
        pnum = port_item.get("port")
        svc = port_item.get("service", "unknown")
        p_conf = _conf_from_dict(port_item.get("confidence"), "api_verified")
        svc_val = f"{host}:{pnum}/{svc}"
        session.add_entity(
            Entity(
                entity_type="service",
                value=svc_val,
                attributes={"port": pnum, "service": svc, "banner": port_item.get("banner", "")},
                confidence=p_conf,
                source="active_port_scan",
            )
        )
        session.add_edge(Edge(root_type, host, "service", svc_val, "EXPOSES_PORT", p_conf, source="active_port_scan"))
        session.add_finding(
            Finding(
                category="open_port",
                key=f"{host}:{pnum}",
                value={"service": svc, "banner": port_item.get("banner", "")},
                severity="medium" if pnum in (21, 22, 3306, 5432, 6379) else "info",
                confidence=p_conf,
                source="active_port_scan",
            )
        )

    for probe in raw.get("http_probes", []) or []:
        if probe.get("alive"):
            p_conf = _conf_from_dict(probe.get("confidence"), "api_verified")
            url_val = probe.get("final_url") or probe.get("url") or probe.get("host")
            session.add_entity(
                Entity(
                    entity_type="url",
                    value=url_val,
                    attributes={
                        "status_code": probe.get("status_code"),
                        "title": probe.get("title"),
                        "server": probe.get("server"),
                        "latency_ms": probe.get("latency_ms"),
                        "favicon_md5": probe.get("favicon_md5"),
                    },
                    confidence=p_conf,
                    source="active_http_probe",
                )
            )
            session.add_edge(Edge(root_type, host, "url", url_val, "HOSTS_LIVE_HTTP", p_conf, source="active_http_probe"))

    tls = raw.get("tls") or {}
    if tls.get("valid"):
        tls_conf = evaluate_confidence("ssl_peer_cert")
        session.add_finding(
            Finding(
                category="tls_certificate",
                key=host,
                value={
                    "tls_version": tls.get("tls_version"),
                    "cipher": tls.get("cipher"),
                    "issuer": tls.get("issuer"),
                    "not_after": tls.get("not_after"),
                    "sans_count": tls.get("sans_count", 0),
                },
                severity="info",
                confidence=tls_conf,
                source="active_tls",
            )
        )
        for san in (tls.get("sans") or [])[:15]:
            clean_san = str(san).lstrip("*.")
            if clean_san and clean_san.lower() != host.lower():
                session.add_entity(Entity("subdomain", clean_san, attributes={"via": "tls_san"}, confidence=tls_conf, source="active_tls"))
                session.add_edge(Edge(root_type, host, "subdomain", clean_san, "TLS_SAN", tls_conf, source="active_tls"))


def _normalize_waf(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("http_header")
    target = raw.get("target") or session.target
    session.add_entity(Entity("domain", target, attributes={"url": raw.get("url"), "server": raw.get("server")}, confidence=conf, source="waf_detector"))
    for item in raw.get("detected", []) or []:
        prov = item.get("provider", "Unknown WAF")
        session.add_entity(Entity("technology", prov, attributes={"category": item.get("category")}, confidence=conf, source="waf_detector"))
        session.add_edge(Edge("domain", target, "technology", prov, "PROTECTED_BY", conf, source="waf_detector"))
        session.add_finding(
            Finding(
                category="waf_cdn",
                key=prov,
                value={"category": item.get("category"), "evidence": item.get("evidence", [])},
                severity="info",
                confidence=conf,
                source="waf_detector",
            )
        )


def _normalize_tech(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("http_header")
    target = raw.get("target") or session.target
    session.add_entity(Entity("domain", target, attributes={"url": raw.get("url")}, confidence=conf, source="tech_fingerprint"))
    for t in raw.get("technologies", []) or []:
        name = t.get("name", "")
        if not name:
            continue
        label = f"{name} {t['version']}".strip() if t.get("version") else name
        session.add_entity(Entity("technology", label, attributes={"category": t.get("category"), "version": t.get("version", "")}, confidence=conf, source="tech_fingerprint"))
        session.add_edge(Edge("domain", target, "technology", label, "USES_TECH", conf, source="tech_fingerprint"))
        session.add_finding(
            Finding(
                category="tech_stack",
                key=label,
                value={"category": t.get("category"), "evidence": t.get("evidence", [])},
                severity="info",
                confidence=conf,
                source="tech_fingerprint",
            )
        )


def _normalize_takeover(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("dns_direct")
    target = raw.get("target") or session.target
    session.add_entity(Entity("subdomain", target, attributes={"risk_level": raw.get("risk_level")}, confidence=conf, source="takeover_check"))
    for cn in raw.get("cnames", []) or []:
        session.add_entity(Entity("domain", cn, attributes={"role": "cname_target"}, confidence=conf, source="takeover_check"))
        session.add_edge(Edge("subdomain", target, "domain", cn, "CNAME_TO", conf, source="takeover_check"))
    sev = "high" if raw.get("vulnerable") else ("low" if raw.get("risk_level") == "low" else "info")
    session.add_finding(
        Finding(
            category="subdomain_takeover",
            key=target,
            value={"matched_service": raw.get("matched_service"), "risk_level": raw.get("risk_level"), "reason": raw.get("reason")},
            severity=sev,
            confidence=conf,
            source="takeover_check",
        )
    )


def _normalize_cve(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("api_verified")
    query = raw.get("query") or session.target
    session.add_entity(Entity("technology", query, attributes={"total_cves": raw.get("total_found", 0)}, confidence=conf, source="cve_intel"))
    for c in raw.get("cves", []) or []:
        cid = c.get("cve_id", "")
        if not cid:
            continue
        sev = str(c.get("severity", "info")).lower()
        if sev not in ("critical", "high", "medium", "low", "info"):
            sev = "info"
        session.add_entity(Entity("vulnerability", cid, attributes={"cvss": c.get("cvss"), "in_kev": c.get("in_kev")}, confidence=conf, source="cve_intel"))
        session.add_edge(Edge("technology", query, "vulnerability", cid, "AFFECTED_BY", conf, source="cve_intel"))
        session.add_finding(
            Finding(
                category="cve_intel",
                key=cid,
                value={"cvss": c.get("cvss"), "in_kev": c.get("in_kev"), "summary": c.get("summary")},
                severity=sev,
                confidence=conf,
                source="cve_intel",
            )
        )


def _normalize_asn_bgp(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("rdap_verified")
    root_val = raw.get("ip") or raw.get("asn") or session.target
    root_type = "ip" if raw.get("ip") else "asn"
    session.add_entity(Entity(root_type, root_val, attributes={"holder": raw.get("holder")}, confidence=conf, source="asn_bgp"))
    if raw.get("asn") and root_type == "ip":
        session.add_entity(Entity("asn", raw["asn"], attributes={"holder": raw.get("holder")}, confidence=conf, source="asn_bgp"))
        session.add_edge(Edge("ip", root_val, "asn", raw["asn"], "ANNOUNCED_BY", conf, source="asn_bgp"))
    for pref in (raw.get("prefixes") or [])[:20]:
        session.add_finding(Finding(category="bgp_prefix", key=pref, value=raw.get("asn"), severity="info", confidence=conf, source="asn_bgp"))
    for dom in (raw.get("reverse_ip_domains") or [])[:25]:
        session.add_entity(Entity("domain", dom, attributes={"via": "reverse_ip"}, confidence=evaluate_confidence("passive_third_party"), source="asn_bgp"))
        session.add_edge(Edge(root_type, root_val, "domain", dom, "CO_HOSTED", evaluate_confidence("passive_third_party"), source="asn_bgp"))


def _normalize_file_forensics(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("local_file_metadata")
    fname = raw.get("filename") or session.target
    hashes = raw.get("hashes") or {}
    session.add_entity(Entity("file", fname, attributes={"sha256": hashes.get("sha256"), "magic_type": raw.get("magic_type"), "entropy": raw.get("entropy")}, confidence=conf, source="file_forensics"))
    session.add_finding(
        Finding(
            category="file_dfir",
            key=fname,
            value={"hashes": hashes, "magic_type": raw.get("magic_type"), "entropy": raw.get("entropy"), "entropy_assessment": raw.get("entropy_assessment")},
            severity="medium" if (raw.get("entropy") or 0) >= 7.2 else "info",
            confidence=conf,
            source="file_forensics",
        )
    )
    iocs = raw.get("embedded_iocs") or {}
    for ip in (iocs.get("ips") or [])[:15]:
        session.add_entity(Entity("ip", ip, attributes={"via": "embedded_string"}, confidence=conf, source="file_forensics"))
        session.add_edge(Edge("file", fname, "ip", ip, "CONTAINS_IOC", conf, source="file_forensics"))
    for url in (iocs.get("urls") or [])[:15]:
        session.add_entity(Entity("url", url, attributes={"via": "embedded_string"}, confidence=conf, source="file_forensics"))
        session.add_edge(Edge("file", fname, "url", url, "CONTAINS_IOC", conf, source="file_forensics"))


def _normalize_token_audit(session: ScanSession, raw: Any) -> None:
    if not isinstance(raw, dict):
        return
    conf = evaluate_confidence("local_file_metadata")
    label = raw.get("name") or raw.get("type") or "token"
    session.add_entity(Entity("token", str(label), attributes={"type": raw.get("type")}, confidence=conf, source="token_audit"))
    for iss in raw.get("issues", []) or []:
        session.add_finding(
            Finding(
                category="token_security",
                key=iss.get("code", "ISSUE"),
                value=iss.get("detail", ""),
                severity=iss.get("severity", "info"),
                confidence=conf,
                source="token_audit",
            )
        )


def _normalize_generic(session: ScanSession, raw: Any) -> None:
    conf = evaluate_confidence("passive_third_party")
    session.add_entity(
        Entity(entity_type=session.target_type, value=session.target, confidence=conf, source=session.module)
    )
    if isinstance(raw, dict):
        for k, v in raw.items():
            session.add_finding(
                Finding(category=session.module, key=str(k), value=v, severity="info", confidence=conf, source=session.module)
            )
