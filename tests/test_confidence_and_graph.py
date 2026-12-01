"""
tests/test_confidence_and_graph.py — Güven Skoru ve Zengin NetworkX Grafik Testleri
"""

from __future__ import annotations

from pathlib import Path

import networkx as nx

from core.confidence import evaluate_confidence, score_to_level
from core.models import ConfidenceLevel
from core.normalizer import build_scan_session
from modules.network_mapper import build_network, build_network_from_session
from utils.exporters import export_graphml


def test_confidence_levels_and_multi_source_boost() -> None:
    high = evaluate_confidence("api_verified")
    assert high.level == ConfidenceLevel.HIGH
    assert high.score >= 0.80

    med = evaluate_confidence("passive_ct_log")
    assert med.level == ConfidenceLevel.MEDIUM
    assert 0.45 <= med.score < 0.80

    low = evaluate_confidence("http_status_only")
    assert low.level == ConfidenceLevel.LOW
    assert low.score < 0.45

    # Birden fazla pasif kaynak doğrulaması güven skorunu HIGH düzeyine çıkarır
    boosted = evaluate_confidence("passive_ct_log", corroborating_sources=3)
    assert boosted.level == ConfidenceLevel.HIGH
    assert boosted.score > med.score

    assert score_to_level(0.90) == ConfidenceLevel.HIGH
    assert score_to_level(0.60) == ConfidenceLevel.MEDIUM
    assert score_to_level(0.20) == ConfidenceLevel.LOW


def test_enriched_network_graph_and_graphml_roundtrip(tmp_path: Path) -> None:
    raw = [
        {
            "platform": "GitHub",
            "category": "Geliştirici",
            "value": "https://github.com/alice",
            "found": True,
            "status_code": 200,
            "metadata": {"emails": ["alice@corp.io"], "blog": "https://alice.dev"},
            "confidence": evaluate_confidence("api_verified").to_dict(),
        },
        {
            "platform": "Reddit",
            "category": "Sosyal Medya",
            "value": "https://www.reddit.com/user/alice",
            "found": True,
            "status_code": 200,
            "metadata": {},
            "confidence": evaluate_confidence("http_status_only").to_dict(),
        },
    ]

    session = build_scan_session("username", "alice", raw)
    G = build_network_from_session(session)

    assert G.number_of_nodes() >= 4  # username, 2 profiles, email, blog domain
    assert G.number_of_edges() >= 4

    # Düğüm ve kenar metadata doğrulaması
    for _, attrs in G.nodes(data=True):
        assert "confidence_level" in attrs
        assert "confidence_score" in attrs
        assert "source" in attrs
        assert "type" in attrs

    edge_types = {attrs["edge_type"] for _, _, attrs in G.edges(data=True)}
    assert "HAS_PROFILE" in edge_types
    assert "HAS_EMAIL" in edge_types
    assert "LINKED_DOMAIN" in edge_types

    # GraphML dışa aktarım ve NetworkX ile geri okuma (Gephi/Neo4j XML uyumu)
    gml_path = export_graphml(G, "alice_graph", output_dir=tmp_path)
    assert gml_path.exists()
    reloaded = nx.read_graphml(gml_path)
    assert reloaded.number_of_nodes() == G.number_of_nodes()
    assert reloaded.number_of_edges() == G.number_of_edges()


def test_backward_compatible_build_network() -> None:
    legacy_rows = [
        {"source": "username_lookup", "type": "username", "value": "https://github.com/bob"},
        {"source": "username_lookup", "type": "username", "value": "https://gitlab.com/bob"},
    ]
    G = build_network(legacy_rows)
    assert G.number_of_nodes() == 2
    assert G.number_of_edges() == 1
    edge_data = next(iter(G.edges(data=True)))[2]
    assert edge_data["source"] == "username_lookup"
    assert "confidence_level" in edge_data
    assert "edge_type" in edge_data
