"""
core/batch_engine.py — Toplu Hedef Taraması (--targets-file) & Full Target Recon
================================================================================
- Bir dosyadan çoklu hedef (domain, IP, e-posta, kullanıcı adı) okuyup
  asenkron olarak tarar ve tüm bulguları tek korelasyon oturumunda birleştirir.
- Full Target Recon: Tek bir hedefin tipini otomatik algılar ve o hedefe
  uygun tüm pasif modülleri paralel yürütür (örn. domain -> RDAP + Subdomains
  + Web Recon + IP).
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn
from rich.table import Table

from config import console
from core.models import ScanSession
from core.normalizer import build_scan_session
from core.pivot_engine import FREE_EMAIL_PROVIDERS
from utils.validators import infer_target_type, sanitize_domain, validate_safe_file

ModuleRunner = Callable[[str], Awaitable[Any]]


def load_targets_file(file_path: str | Path, *, max_targets: int = 200) -> list[str]:
    """Hedef listesi dosyasını güvenli biçimde okur, yorumları atlar ve tekilleştirir."""
    safe_path = validate_safe_file(file_path, max_size_mb=5.0)
    targets: list[str] = []
    seen: set[str] = set()
    for raw_line in safe_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key = line.lower()
        if key not in seen:
            seen.add(key)
            targets.append(line)
        if len(targets) >= max_targets:
            break
    return targets


def _default_batch_runners() -> dict[str, ModuleRunner]:
    async def _username(t: str) -> Any:
        from modules.username_lookup import lookup_username, to_dict_list
        return to_dict_list(await lookup_username(t, show_progress=False))

    async def _email(t: str) -> Any:
        from modules.email_osint import analyze_email
        return await analyze_email(t)

    async def _subdomains(t: str) -> Any:
        from modules.subdomain_recon import discover_subdomains
        return await discover_subdomains(t)

    async def _ip(t: str) -> Any:
        from modules.ip_lookup import lookup_ip
        return await lookup_ip(t)

    async def _web(t: str) -> Any:
        from modules.scraper import scrape_target
        return await scrape_target(t)

    async def _rdap(t: str) -> Any:
        from modules.rdap_lookup import lookup_rdap
        return await lookup_rdap(t)

    async def _phone(t: str) -> Any:
        from modules.phone_lookup import analyze_phone
        return analyze_phone(t)

    async def _exif(t: str) -> Any:
        from modules.metadata_extractor import extract_metadata
        return extract_metadata(t)

    async def _geoint(t: str) -> Any:
        from modules.geoint import lookup_coords
        parts = [p.strip() for p in t.split(",")]
        return await lookup_coords(parts[0], parts[1]) if len(parts) == 2 else {}

    return {
        "username": _username,
        "email": _email,
        "subdomains": _subdomains,
        "ip": _ip,
        "web_recon": _web,
        "scrape": _web,
        "rdap": _rdap,
        "whois": _rdap,
        "phone": _phone,
        "exif": _exif,
        "geoint": _geoint,
    }


def _auto_module_for_target(target: str) -> str:
    ttype = infer_target_type(target)
    return {
        "email": "email",
        "ip": "ip",
        "url": "web_recon",
        "domain": "subdomains",
        "file": "exif",
        "username": "username",
    }.get(ttype, "username")


async def run_batch_scan(
    targets: list[str],
    *,
    module: str = "auto",
    concurrency: int = 4,
    runners: Optional[dict[str, ModuleRunner]] = None,
    show_progress: bool = True,
) -> tuple[ScanSession, list[dict[str, Any]]]:
    """Çoklu hedefleri eşzamanlı tarar ve tek bir birleşik ScanSession üretir."""
    active_runners = runners if runners is not None else _default_batch_runners()
    sem = asyncio.Semaphore(max(1, int(concurrency)))

    master = ScanSession(
        target=f"batch({len(targets)}_targets)",
        target_type="batch",
        module=f"batch:{module}",
    )
    records: list[dict[str, Any]] = []
    raw_map: dict[str, Any] = {}

    use_progress = show_progress and ("pytest" not in sys.modules)

    async def _process_one(tgt: str) -> dict[str, Any]:
        chosen_mod = _auto_module_for_target(tgt) if module == "auto" else module.lower()
        runner = active_runners.get(chosen_mod)
        if runner is None:
            return {"target": tgt, "module": chosen_mod, "status": "error", "error": f"Modül yok: {chosen_mod}"}
        async with sem:
            try:
                out = await runner(tgt)
                sub_session = build_scan_session(chosen_mod, tgt, out)
                return {
                    "target": tgt,
                    "module": chosen_mod,
                    "status": "completed",
                    "raw": out,
                    "session": sub_session,
                }
            except Exception as exc:
                return {"target": tgt, "module": chosen_mod, "status": "error", "error": str(exc)}

    if use_progress:
        with Progress(
            SpinnerColumn(style="#d946ef"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=32, complete_style="#d946ef", finished_style="#10b981"),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            task_id = progress.add_task(f"Toplu Tarama ({len(targets)} hedef)", total=len(targets))
            tasks = [asyncio.create_task(_process_one(t)) for t in targets]
            for coro in asyncio.as_completed(tasks):
                item = await coro
                records.append(item)
                progress.update(task_id, advance=1, description=f"Tarandı: {item['target']} [{item['module']}]")
    else:
        records = list(await asyncio.gather(*(_process_one(t) for t in targets)))

    ok_count = 0
    err_count = 0
    for rec in records:
        if rec["status"] == "completed" and "session" in rec:
            ok_count += 1
            sub: ScanSession = rec["session"]
            raw_map[f"{rec['module']}:{rec['target']}"] = rec["raw"]
            for e in sub.entities:
                master.add_entity(e)
            for f in sub.findings:
                master.add_finding(f)
            for edge in sub.edges:
                master.add_edge(edge)
        else:
            err_count += 1

    master.raw_result = raw_map
    master.summary = {
        "targets_total": len(targets),
        "targets_ok": ok_count,
        "targets_error": err_count,
        "entities_count": len(master.entities),
        "findings_count": len(master.findings),
        "edges_count": len(master.edges),
    }

    summary_records = [
        {
            "target": r["target"],
            "module": r["module"],
            "status": r["status"],
            "error": r.get("error"),
            "entities": len(r["session"].entities) if "session" in r else 0,
        }
        for r in records
    ]
    return master, summary_records


async def run_full_target_recon(
    target: str,
    *,
    runners: Optional[dict[str, ModuleRunner]] = None,
) -> tuple[ScanSession, list[dict[str, Any]]]:
    """
    Tek bir hedefin tipini otomatik algılar ve ilgili tüm pasif OSINT modüllerini
    birlikte çalıştırıp tek korelasyon oturumunda birleştirir.
    """
    active_runners = runners if runners is not None else _default_batch_runners()
    ttype = infer_target_type(target)

    plan: list[tuple[str, str]] = []
    if ttype in ("domain", "url"):
        dom = sanitize_domain(target)
        url = target if target.startswith(("http://", "https://")) else f"https://{dom}"
        plan = [
            ("rdap", dom),
            ("subdomains", dom),
            ("web_recon", url),
            ("ip", dom),
        ]
    elif ttype == "ip":
        plan = [("ip", target), ("rdap", target)]
    elif ttype == "email":
        plan = [("email", target)]
        dom = target.split("@", 1)[1].strip().lower()
        if dom not in FREE_EMAIL_PROVIDERS:
            plan.append(("rdap", dom))
            plan.append(("subdomains", dom))
    elif ttype == "file":
        plan = [("exif", target)]
    else:
        plan = [("username", target)]

    master = ScanSession(
        target=target,
        target_type=ttype,
        module=f"full_recon:{ttype}",
    )
    step_summaries: list[dict[str, Any]] = []
    raw_map: dict[str, Any] = {}

    async def _exec(mod_name: str, tgt_val: str) -> dict[str, Any]:
        fn = active_runners.get(mod_name)
        if fn is None:
            return {"module": mod_name, "target": tgt_val, "status": "skipped"}
        try:
            out = await fn(tgt_val)
            sub = build_scan_session(mod_name, tgt_val, out)
            return {"module": mod_name, "target": tgt_val, "status": "completed", "raw": out, "session": sub}
        except Exception as exc:
            return {"module": mod_name, "target": tgt_val, "status": "error", "error": str(exc)}

    results = await asyncio.gather(*(_exec(m, t) for m, t in plan))
    for item in results:
        if item["status"] == "completed" and "session" in item:
            sub: ScanSession = item["session"]
            raw_map[f"{item['module']}:{item['target']}"] = item["raw"]
            for e in sub.entities:
                master.add_entity(e)
            for f in sub.findings:
                master.add_finding(f)
            for edge in sub.edges:
                master.add_edge(edge)
            step_summaries.append(
                {
                    "module": item["module"],
                    "target": item["target"],
                    "status": "completed",
                    "entities": len(sub.entities),
                    "findings": len(sub.findings),
                }
            )
        else:
            step_summaries.append(
                {
                    "module": item["module"],
                    "target": item["target"],
                    "status": item["status"],
                    "error": item.get("error"),
                    "entities": 0,
                    "findings": 0,
                }
            )

    master.raw_result = raw_map
    master.summary = {
        "inferred_type": ttype,
        "modules_executed": len(step_summaries),
        "entities_count": len(master.entities),
        "findings_count": len(master.findings),
        "edges_count": len(master.edges),
    }
    return master, step_summaries


def display_batch_summary(session: ScanSession, rows: list[dict[str, Any]]) -> None:
    table = Table(title=f"Toplu / Full Recon Özeti — {session.target}", border_style="#d946ef")
    table.add_column("Modül", style="cyan")
    table.add_column("Hedef", style="white")
    table.add_column("Durum", width=12)
    table.add_column("Varlık", justify="center", style="green")
    table.add_column("Not / Hata", style="dim")

    for r in rows:
        st = "[bold green]TAMAM[/bold green]" if r["status"] == "completed" else "[bold red]HATA[/bold red]"
        table.add_row(r["module"], r["target"], st, str(r.get("entities", 0)), str(r.get("error") or "—"))

    console.print(table)
    console.print(
        Panel(
            f"[bold cyan]Scan ID:[/] {session.scan_id}\n"
            f"[bold green]Toplam Varlık:[/] {len(session.entities)}  |  "
            f"[bold yellow]Bulgu:[/] {len(session.findings)}  |  "
            f"[bold magenta]Kenar:[/] {len(session.edges)}",
            title="Birleştirilmiş Korelasyon Oturumu",
            border_style="cyan",
        )
    )
