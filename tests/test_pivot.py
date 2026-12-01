"""
tests/test_pivot.py — --pivot Zincirleme Tarama, Korelasyon ve Döngü Koruması Testleri
"""

from __future__ import annotations

import pytest

from core.confidence import evaluate_confidence
from core.pivot_engine import run_pivot_pipeline


@pytest.mark.asyncio
async def test_pivot_chains_username_to_email_to_subdomains_to_ip_and_geoint() -> None:
    calls: list[tuple[str, str]] = []

    async def mock_username(target: str):
        calls.append(("username", target))
        return [
            {
                "platform": "GitHub",
                "category": "Geliştirici",
                "value": f"https://github.com/{target}",
                "found": True,
                "status_code": 200,
                "metadata": {"emails": ["dev@acme-sec.example"]},
                "confidence": evaluate_confidence("api_verified").to_dict(),
            }
        ]

    async def mock_email(target: str):
        calls.append(("email", target))
        return {
            "email": target,
            "valid_format": True,
            "domain": "acme-sec.example",
            "mx_record_exists": True,
            "mx_records": ["mx.acme-sec.example"],
            "provider": "Acme-sec",
            "username_variants": ["dev"],
            "registered_services": {
                "GitHub": {"registered": True, "details": "GitHub profili: @johndoe"}
            },
            "registered_count": 1,
            "breaches": [],
            "breach_count": 0,
        }

    async def mock_subdomains(target: str):
        calls.append(("subdomains", target))
        return {
            "domain": target,
            "total": 1,
            "subdomains": [f"api.{target}"],
            "subdomain_details": [
                {
                    "subdomain": f"api.{target}",
                    "sources": ["crt.sh"],
                    "dns": {"A": ["203.0.113.42"], "AAAA": [], "CNAME": []},
                }
            ],
            "dns_records": {"A": ["203.0.113.42"]},
            "takeover_signals": [],
        }

    async def mock_ip(target: str):
        calls.append(("ip", target))
        return {
            "target": target,
            "ip": target,
            "query_ip": target,
            "is_domain": False,
            "resolved_ips": [],
            "reverse_dns": "api.acme-sec.example",
            "geolocation": {
                "status": "success",
                "country": "Turkey",
                "city": "Istanbul",
                "lat": 41.0082,
                "lon": 28.9784,
            },
        }

    async def mock_geoint(target: str):
        calls.append(("geoint", target))
        return {"display_name": "Fatih, Istanbul, Turkey", "address": {"city": "Istanbul"}}

    runners = {
        "username": mock_username,
        "email": mock_email,
        "subdomains": mock_subdomains,
        "ip": mock_ip,
        "geoint": mock_geoint,
    }

    res = await run_pivot_pipeline("username", "johndoe", max_depth=4, runners=runners)

    executed_mods = [m for m, _ in calls]
    assert "username" in executed_mods
    assert "email" in executed_mods
    assert "subdomains" in executed_mods
    assert "ip" in executed_mods
    assert "geoint" in executed_mods

    # Döngü koruması: johndoe kullanıcı adı GitHub email dönüşünde TEKRAR çalıştırılmamalı!
    assert calls.count(("username", "johndoe")) == 1

    # Birleştirilmiş oturumda tüm varlık türleri ve kenarlar bulunmalı
    entity_types = {e.entity_type for e in res.session.entities}
    assert {"username", "email", "domain", "subdomain", "ip", "coordinates", "location"} <= entity_types
    assert any(edge.edge_type == "PIVOTED_TO" for edge in res.session.edges)


@pytest.mark.asyncio
async def test_pivot_respects_max_depth_and_free_email_filter() -> None:
    calls: list[tuple[str, str]] = []

    async def mock_email(target: str):
        calls.append(("email", target))
        return {
            "email": target,
            "domain": "gmail.com",  # Ücretsiz sağlayıcı -> subdomains pivot tetiklememeli
            "mx_record_exists": True,
            "registered_services": {},
            "breaches": [],
        }

    async def mock_subdomains(target: str):
        calls.append(("subdomains", target))
        return {"domain": target, "subdomains": [], "dns_records": {}}

    res = await run_pivot_pipeline(
        "email",
        "person@gmail.com",
        max_depth=2,
        runners={"email": mock_email, "subdomains": mock_subdomains},
    )
    assert calls == [("email", "person@gmail.com")]
    assert len(res.steps) == 1


@pytest.mark.asyncio
async def test_pivot_handles_partial_module_failure_gracefully() -> None:
    async def mock_ip(target: str):
        return {
            "target": target,
            "ip": target,
            "query_ip": target,
            "is_domain": False,
            "geolocation": {"status": "success", "lat": 40.0, "lon": 29.0},
        }

    async def failing_geoint(target: str):
        raise RuntimeError("Simulated upstream outage")

    res = await run_pivot_pipeline(
        "ip",
        "198.51.100.1",
        max_depth=1,
        runners={"ip": mock_ip, "geoint": failing_geoint},
    )
    assert len(res.steps) == 2
    assert res.steps[0].status == "completed"
    assert res.steps[1].status == "error"
    assert "outage" in (res.steps[1].error or "")
