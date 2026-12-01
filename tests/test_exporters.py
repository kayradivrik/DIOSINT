"""
tests/test_exporters.py — STIX 2.1, MISP Event ve GraphML Dışa Aktarım Testleri
"""

from __future__ import annotations

import json
from pathlib import Path

import networkx as nx

from core.confidence import evaluate_confidence
from core.models import Edge, Entity, Finding, ScanSession
from utils.exporters import build_misp_event, build_stix_bundle, export_session


def _sample_session() -> ScanSession:
    session = ScanSession(target="example.org", target_type="domain", module="subdomains")
    session.add_entity(
        Entity("domain", "example.org", confidence=evaluate_confidence("dns_direct"), source="subdomain_recon")
    )
    session.add_entity(
        Entity("subdomain", "api.example.org", confidence=evaluate_confidence("multi_source_passive"), source="crt.sh,otx")
    )
    session.add_entity(
        Entity("ip", "93.184.216.34", confidence=evaluate_confidence("dns_direct"), source="dns_doh")
    )
    session.add_entity(
        Entity("email", "sec@example.org", confidence=evaluate_confidence("api_verified"), source="web_recon")
    )
    session.add_entity(
        Entity(
            "coordinates",
            "41.0082,28.9784",
            attributes={"lat": 41.0082, "lon": 28.9784, "display_name": "Istanbul"},
            confidence=evaluate_confidence("api_verified"),
            source="exif_gps",
        )
    )
    session.add_edge(
        Edge("domain", "example.org", "subdomain", "api.example.org", "HAS_SUBDOMAIN", evaluate_confidence("multi_source_passive"))
    )
    session.add_edge(
        Edge("subdomain", "api.example.org", "ip", "93.184.216.34", "RESOLVES_TO", evaluate_confidence("dns_direct"))
    )
    session.add_finding(
        Finding("takeover_signal", "old.example.org", "GitHub Pages -> old.github.io", severity="high", confidence=evaluate_confidence("heuristic_signal"))
    )
    return session


def test_stix_21_bundle_structure() -> None:
    session = _sample_session()
    bundle = build_stix_bundle(session)

    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert bundle["id"].startswith("bundle--")

    types = {obj["type"] for obj in bundle["objects"]}
    assert {"identity", "domain-name", "ipv4-addr", "email-addr", "location", "relationship", "note"} <= types

    rels = [obj for obj in bundle["objects"] if obj["type"] == "relationship"]
    assert len(rels) == 2
    assert all(0 <= r["confidence"] <= 100 for r in rels)


def test_misp_event_structure() -> None:
    session = _sample_session()
    misp = build_misp_event(session)

    assert "Event" in misp
    ev = misp["Event"]
    assert "uuid" in ev and "Attribute" in ev
    attr_types = {a["type"] for a in ev["Attribute"]}
    assert {"domain", "hostname", "ip-dst", "email-src", "comment"} <= attr_types
    assert any(tag["name"] == "tlp:clear" for tag in ev["Tag"])


def test_export_session_writes_all_formats(tmp_path: Path) -> None:
    session = _sample_session()
    outputs = export_session(session, ["stix", "misp", "graphml"], base_name="test_exp", output_dir=tmp_path)

    assert set(outputs.keys()) == {"stix", "misp", "graphml"}
    for path in outputs.values():
        assert path.exists()

    stix_data = json.loads(outputs["stix"].read_text(encoding="utf-8"))
    assert stix_data["spec_version"] == "2.1"

    misp_data = json.loads(outputs["misp"].read_text(encoding="utf-8"))
    assert "Event" in misp_data

    G = nx.read_graphml(outputs["graphml"])
    assert G.number_of_nodes() == 5
    assert G.number_of_edges() == 2
