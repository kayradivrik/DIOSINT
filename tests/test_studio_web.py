"""
tests/test_studio_web.py — DIOSINT Studio FastAPI Web Dashboard Offline Testleri
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from core.database import DiosintDatabase
from core.normalizer import build_scan_session
from modules.phone_lookup import analyze_phone
from utils.cache_manager import ResponseCache
from web.studio_app import create_studio_app


def test_studio_api_endpoints_end_to_end(tmp_path: Path) -> None:
    test_db = DiosintDatabase(db_path=tmp_path / "studio.db")
    test_cache = ResponseCache(db_path=tmp_path / "studio_cache.db")

    s1 = build_scan_session("phone", "+905321234567", analyze_phone("+905321234567", display=False))
    s2 = build_scan_session("phone", "+905421234567", analyze_phone("+905421234567", display=False))
    test_db.save_scan(s1)
    test_db.save_scan(s2)

    app = create_studio_app(database=test_db, cache=test_cache)
    client = TestClient(app)

    # 1. Ana SPA HTML sayfası
    r_index = client.get("/")
    assert r_index.status_code == 200
    assert "DIOSINT Studio" in r_index.text

    # 2. Health endpoint
    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    assert r_health.json()["saved_scans"] == 2

    # 3. Tarama listesi & tekil detay
    r_list = client.get("/api/scans")
    assert r_list.status_code == 200
    assert r_list.json()["count"] == 2

    r_detail = client.get(f"/api/scans/{s1.scan_id}")
    assert r_detail.status_code == 200
    assert r_detail.json()["target"] == "+905321234567"

    # 4. Etkileşimli korelasyon grafiği verisi
    r_graph = client.get(f"/api/scans/{s1.scan_id}/graph")
    assert r_graph.status_code == 200
    assert len(r_graph.json()["nodes"]) >= 1

    # 5. Canlı --diff API'si
    r_diff = client.get("/api/diff", params={"baseline": s1.scan_id, "current": s2.scan_id})
    assert r_diff.status_code == 200
    assert r_diff.json()["has_changes"] is True

    # 6. Tüm CTI ve Executive HTML dışa aktarım uçları
    assert client.get(f"/api/scans/{s1.scan_id}/export/stix").json()["spec_version"] == "2.1"
    assert "Event" in client.get(f"/api/scans/{s1.scan_id}/export/misp").json()
    assert "<graphml" in client.get(f"/api/scans/{s1.scan_id}/export/graphml").text
    assert "DIOSINT" in client.get(f"/api/scans/{s1.scan_id}/export/html").text

    # 7. UI üzerinden yeni offline tarama (phone) başlatma
    r_scan = client.post("/api/scan", json={"module": "phone", "target": "+905551234567"})
    assert r_scan.status_code == 200
    new_id = r_scan.json()["scan_id"]
    assert test_db.get_scan(new_id) is not None

    # 8. Aktif tarama yetki onayı olmadan 403 reddetmeli!
    r_unauth = client.post("/api/scan", json={"module": "active_recon", "target": "127.0.0.1", "authorized": False})
    assert r_unauth.status_code == 403

    # 9. Silme ve önbellek temizleme
    assert client.delete(f"/api/scans/{new_id}").status_code == 200
    assert client.post("/api/cache/clear").status_code == 200
