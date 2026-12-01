"""
web/studio_app.py — DIOSINT Studio Yerel Web Dashboard (FastAPI)
================================================================
Tek komutla (`diosint web` / `python main.py web`) http://127.0.0.1:8080
üzerinde çalışan yerel karanlık-tema OSINT analiz, etkileşimli korelasyon
grafiği, görsel --diff ve tek tıkla STIX/MISP/GraphML dışa aktarım arayüzü.
"""

from __future__ import annotations

import asyncio
import json
import socket
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from config import RESOURCE_DIR, STUDIO_HOST, STUDIO_PORT, VERSION
from core.batch_engine import run_full_target_recon
from core.database import DiosintDatabase, db as global_db
from core.diff_engine import compare_scans
from core.normalizer import build_scan_session
from core.pivot_engine import run_pivot_pipeline
from core.plugin_manager import plugin_manager
from utils.cache_manager import ResponseCache, response_cache as global_cache
from utils.exporters import build_misp_event, build_stix_bundle, export_graphml
from utils.http_client import configure_http_client
from utils.logger import logger
from utils.output_handler import generate_html_report

TEMPLATES_DIR = RESOURCE_DIR / "web" / "templates"
if not TEMPLATES_DIR.exists():
    TEMPLATES_DIR = Path(__file__).parent / "templates"


class LaunchScanRequest(BaseModel):
    module: str = Field(..., description="username | email | subdomains | ip | web_recon | rdap | phone | full_recon | active_recon")
    target: str = Field(..., min_length=1, max_length=256)
    pivot: bool = False
    max_depth: int = Field(default=2, ge=1, le=4)
    no_cache: bool = False
    authorized: bool = False


async def _execute_module(module: str, target: str, *, authorized: bool = False) -> Any:
    mod = module.strip().lower()
    if mod in ("active", "active_recon"):
        from modules.active_recon import AuthorizationRequiredError, run_active_recon
        if not authorized:
            raise AuthorizationRequiredError(
                "Aktif tarama için yetkili izin kutucuğunu işaretlemeniz zorunludur."
            )
        return await run_active_recon(target, authorized=True, display=False)
    if mod == "username":
        from modules.username_lookup import lookup_username, to_dict_list
        return to_dict_list(await lookup_username(target, show_progress=False))
    if mod == "email":
        from modules.email_osint import analyze_email
        return await analyze_email(target)
    if mod == "subdomains":
        from modules.subdomain_recon import discover_subdomains
        return await discover_subdomains(target)
    if mod == "ip":
        from modules.ip_lookup import lookup_ip
        return await lookup_ip(target)
    if mod in ("web_recon", "scrape"):
        from modules.scraper import scrape_target
        return await scrape_target(target)
    if mod in ("rdap", "whois"):
        from modules.rdap_lookup import lookup_rdap
        return await lookup_rdap(target, display=False)
    if mod == "phone":
        from modules.phone_lookup import analyze_phone
        return analyze_phone(target, display=False)
    if mod == "geoint":
        from modules.geoint import lookup_coords
        parts = [p.strip() for p in target.split(",")]
        if len(parts) != 2:
            raise ValueError("GEOINT için 'enlem,boylam' formatı gereklidir.")
        return await lookup_coords(parts[0], parts[1])
    if mod == "darkweb":
        from modules.darkweb import search_darkweb
        return await search_darkweb(target)
    if mod in ("waf", "waf_detector"):
        from modules.waf_detector import detect_waf
        return await detect_waf(target, display=False)
    if mod in ("tech", "tech_fingerprint"):
        from modules.tech_fingerprint import detect_tech_stack
        return await detect_tech_stack(target, display=False)
    if mod in ("takeover", "takeover_check"):
        from modules.takeover_check import check_subdomain_takeover
        return await check_subdomain_takeover(target, display=False)
    if mod in ("cve", "cve_intel"):
        from modules.cve_intel import lookup_cve_intel
        return await lookup_cve_intel(target, display=False)
    if mod in ("asn", "asn_bgp"):
        from modules.asn_bgp import lookup_asn_bgp
        return await lookup_asn_bgp(target, display=False)
    if mod in ("file_forensics", "dfir"):
        from modules.file_forensics import analyze_file_forensics
        return await analyze_file_forensics(target, display=False)
    if mod in ("token", "token_audit"):
        from modules.token_audit import audit_token_or_cookie
        return audit_token_or_cookie(target, display=False)
    raise ValueError(f"Desteklenmeyen web tarama modülü: {module}")


def create_studio_app(
    database: Optional[DiosintDatabase] = None,
    cache: Optional[ResponseCache] = None,
) -> FastAPI:
    """Bağımlılık enjekte edilebilir DIOSINT Studio FastAPI uygulaması üretir."""
    active_db = database if database is not None else global_db
    active_cache = cache if cache is not None else global_cache

    studio = FastAPI(
        title="DIOSINT Studio",
        version=VERSION,
        description="Yerel OSINT Korelasyon, Grafik, --diff ve CTI Dışa Aktarım Arayüzü",
    )

    @studio.get("/", response_class=HTMLResponse)
    async def index() -> HTMLResponse:
        tpl = TEMPLATES_DIR / "studio.html"
        content = tpl.read_text(encoding="utf-8").replace("__DIOSINT_VERSION__", VERSION)
        return HTMLResponse(content=content)

    @studio.get("/api/health")
    async def api_health() -> dict[str, Any]:
        from utils.opsec import opsec

        scans = active_db.list_scans(limit=1000)
        return {
            "status": "ok",
            "version": VERSION,
            "saved_scans": len(scans),
            "cache": active_cache.stats(),
            "plugins": plugin_manager.summary(),
            "opsec": opsec.status_dict(),
        }

    @studio.post("/api/demo")
    async def api_run_demo() -> dict[str, Any]:
        from core.demo_engine import run_offline_demo

        res = run_offline_demo(database=active_db, export_files=False, display=False)
        return {
            "baseline_scan_id": res["baseline_scan_id"],
            "current_scan_id": res["current_scan_id"],
            "diff": res["diff"],
        }

    @studio.get("/api/scans")
    async def api_list_scans(
        target: Optional[str] = Query(default=None),
        module: Optional[str] = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
    ) -> dict[str, Any]:
        scans = active_db.list_scans(target=target, module=module, limit=limit)
        return {"count": len(scans), "scans": scans}

    @studio.get("/api/scans/{scan_id}")
    async def api_get_scan(scan_id: str) -> dict[str, Any]:
        session = active_db.get_scan(scan_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Tarama oturumu bulunamadı")
        return session.to_dict()

    @studio.delete("/api/scans/{scan_id}")
    async def api_delete_scan(scan_id: str) -> dict[str, Any]:
        deleted = active_db.delete_scan(scan_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Tarama oturumu bulunamadı")
        return {"deleted": True, "scan_id": scan_id}

    @studio.get("/api/scans/{scan_id}/graph")
    async def api_scan_graph(scan_id: str) -> dict[str, Any]:
        session = active_db.get_scan(scan_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Tarama oturumu bulunamadı")

        nodes_map: dict[str, dict[str, Any]] = {}
        for ent in session.entities:
            nid = f"{ent.entity_type}:{ent.value}"
            nodes_map[nid] = {
                "id": nid,
                "label": ent.value,
                "type": ent.entity_type,
                "source": ent.source,
                "confidence": ent.confidence.to_dict(),
                "attributes": ent.attributes,
                "evidence": [ev.to_dict() for ev in ent.evidence],
            }

        links: list[dict[str, Any]] = []
        for edge in session.edges:
            sid = f"{edge.source_type}:{edge.source_value}"
            tid = f"{edge.target_type}:{edge.target_value}"
            if sid not in nodes_map:
                nodes_map[sid] = {
                    "id": sid,
                    "label": edge.source_value,
                    "type": edge.source_type,
                    "source": edge.source,
                    "confidence": edge.confidence.to_dict(),
                    "attributes": {},
                    "evidence": [],
                }
            if tid not in nodes_map:
                nodes_map[tid] = {
                    "id": tid,
                    "label": edge.target_value,
                    "type": edge.target_type,
                    "source": edge.source,
                    "confidence": edge.confidence.to_dict(),
                    "attributes": {},
                    "evidence": [],
                }
            links.append(
                {
                    "source": sid,
                    "target": tid,
                    "edge_type": edge.edge_type,
                    "source_module": edge.source,
                    "confidence": edge.confidence.to_dict(),
                    "attributes": edge.attributes,
                    "evidence": [ev.to_dict() for ev in edge.evidence],
                }
            )

        return {"scan_id": scan_id, "nodes": list(nodes_map.values()), "links": links}

    @studio.get("/api/diff")
    async def api_diff(
        baseline: str = Query(..., description="Baz scan_id"),
        current: str = Query(..., description="Güncel scan_id"),
    ) -> dict[str, Any]:
        s_base = active_db.get_scan(baseline)
        s_curr = active_db.get_scan(current)
        if s_base is None or s_curr is None:
            raise HTTPException(status_code=404, detail="Belirtilen scan_id(ler) bulunamadı")
        return compare_scans(s_base, s_curr).to_dict()

    @studio.get("/api/scans/{scan_id}/export/{fmt}")
    async def api_export_scan(scan_id: str, fmt: str) -> Response:
        session = active_db.get_scan(scan_id)
        if session is None:
            raise HTTPException(status_code=404, detail="Tarama oturumu bulunamadı")

        clean_fmt = fmt.strip().lower()
        if clean_fmt == "stix":
            payload = build_stix_bundle(session)
            return JSONResponse(
                content=payload,
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.stix.json"'},
            )
        if clean_fmt == "misp":
            payload = build_misp_event(session)
            return JSONResponse(
                content=payload,
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.misp.json"'},
            )
        if clean_fmt == "json":
            return JSONResponse(
                content=session.to_dict(),
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.json"'},
            )
        if clean_fmt == "html":
            html_doc = generate_html_report(
                session.raw_result,
                session.module,
                session.target,
                datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
                scan_id=session.scan_id,
                session=session,
            )
            return HTMLResponse(
                content=html_doc,
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.html"'},
            )
        if clean_fmt == "graphml":
            with tempfile.TemporaryDirectory() as tmpdir:
                gml_path = export_graphml(session, scan_id, output_dir=Path(tmpdir))
                xml_data = gml_path.read_text(encoding="utf-8")
            return PlainTextResponse(
                content=xml_data,
                media_type="application/graphml+xml",
                headers={"Content-Disposition": f'attachment; filename="{scan_id}.graphml"'},
            )

        raise HTTPException(status_code=400, detail=f"Desteklenmeyen format: {fmt}")

    @studio.post("/api/scan")
    async def api_launch_scan(req: LaunchScanRequest) -> dict[str, Any]:
        configure_http_client(use_cache=not req.no_cache)
        mod = req.module.strip().lower()
        tgt = req.target.strip()
        logger.info("Studio taraması başlatıldı: module=%s target=%s pivot=%s", mod, tgt, req.pivot)

        try:
            if mod == "full_recon":
                session, steps = await asyncio.wait_for(run_full_target_recon(tgt), timeout=90.0)
                prev = active_db.get_latest_scan(tgt, module=session.module)
                active_db.save_scan(session)
                diff_data = compare_scans(prev, session).to_dict() if prev else None
                return {"scan_id": session.scan_id, "summary": session.summary, "steps": steps, "diff": diff_data}

            if req.pivot:
                piv = await asyncio.wait_for(
                    run_pivot_pipeline(mod, tgt, max_depth=req.max_depth),
                    timeout=90.0,
                )
                session = piv.session
            else:
                raw = await asyncio.wait_for(_execute_module(mod, tgt, authorized=req.authorized), timeout=60.0)
                session = build_scan_session(mod, tgt, raw)

            prev = active_db.get_latest_scan(tgt, module=session.module)
            active_db.save_scan(session)
            diff_data = compare_scans(prev, session).to_dict() if prev else None
            return {
                "scan_id": session.scan_id,
                "module": session.module,
                "target": session.target,
                "summary": session.summary,
                "diff": diff_data,
            }
        except asyncio.TimeoutError as exc:
            raise HTTPException(status_code=504, detail="Tarama zaman aşımına uğradı (timeout).") from exc
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            logger.exception("Studio tarama hatası: %s", exc)
            raise HTTPException(status_code=500, detail=f"Tarama hatası: {exc}") from exc

    @studio.post("/api/cache/clear")
    async def api_clear_cache() -> dict[str, Any]:
        removed = active_cache.clear()
        return {"cleared": removed, "stats": active_cache.stats()}

    return studio


def find_available_port(host: str = STUDIO_HOST, start_port: int = STUDIO_PORT, max_tries: int = 20) -> int:
    """İstenen port doluysa otomatik olarak en yakın boş portu bulur (WinError 10048 koruması)."""
    for candidate in range(int(start_port), int(start_port) + max_tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, candidate))
                return candidate
            except OSError:
                continue
    raise OSError(f"{host}:{start_port}-{int(start_port) + max_tries - 1} aralığında boş port bulunamadı.")


def run_studio(host: str = STUDIO_HOST, port: int = STUDIO_PORT, *, auto_fallback: bool = True) -> None:
    """Uvicorn ile yerel DIOSINT Studio sunucusunu port çakışmasına dayanıklı şekilde başlatır."""
    import uvicorn

    chosen_port = find_available_port(host, port) if auto_fallback else port
    if chosen_port != port:
        logger.warning("Port %s dolu olduğu için DIOSINT Studio %s portuna taşındı.", port, chosen_port)
    app_instance = create_studio_app()
    uvicorn.run(app_instance, host=host, port=chosen_port, log_level="info")
