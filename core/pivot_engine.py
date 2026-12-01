"""
core/pivot_engine.py — Otomatik Zincirleme OSINT Tarama Motoru (--pivot)
========================================================================
Bir modülün çıktısından anlamlı varlıkları (e-posta, IP, domain,
koordinat, kullanıcı adı) çıkarır ve ilgili diğer modüllere otomatik
olarak besler. Döngüleri ve sonsuz genişlemeyi engellemek için sıkı
derinlik (max_depth), tip başına sınır (max_per_type) ve visited kümesi
kullanır.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from rich.panel import Panel
from rich.table import Table

from config import PIVOT_MAX_DEPTH, PIVOT_MAX_PER_TYPE, console
from core.confidence import evaluate_confidence
from core.models import Edge, ScanSession
from core.normalizer import build_scan_session
from utils.validators import is_valid_domain, is_valid_email, is_valid_ip, sanitize_domain

# E-posta domain pivot'unda gürültü oluşturacak genel ücretsiz sağlayıcılar
FREE_EMAIL_PROVIDERS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "yandex.com",
    "yandex.ru",
    "mail.ru",
    "aol.com",
    "zoho.com",
    "gmx.com",
    "users.noreply.github.com",
}


@dataclass
class PivotStep:
    """Zincirleme taramadaki tek bir modül adımı."""

    depth: int
    module: str
    target: str
    trigger_reason: str
    parent_target: Optional[str] = None
    parent_type: Optional[str] = None
    status: str = "completed"
    error: Optional[str] = None


@dataclass
class PivotResult:
    """--pivot akışının birleştirilmiş çıktısı."""

    root_module: str
    root_target: str
    session: ScanSession
    steps: list[PivotStep] = field(default_factory=list)
    module_outputs: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_module": self.root_module,
            "root_target": self.root_target,
            "scan_id": self.session.scan_id,
            "steps_count": len(self.steps),
            "steps": [
                {
                    "depth": s.depth,
                    "module": s.module,
                    "target": s.target,
                    "trigger_reason": s.trigger_reason,
                    "status": s.status,
                    "error": s.error,
                }
                for s in self.steps
            ],
            "summary": self.session.summary,
            "entities": [e.to_dict() for e in self.session.entities],
            "findings": [f.to_dict() for f in self.session.findings],
            "edges": [e.to_dict() for e in self.session.edges],
        }


ModuleRunner = Callable[[str], Awaitable[Any]]


def _default_runners() -> dict[str, ModuleRunner]:
    """Varsayılan DIOSINT modül çalıştırıcı haritası (lazy import)."""

    async def _run_username(target: str) -> Any:
        from modules.username_lookup import lookup_username, to_dict_list
        return to_dict_list(await lookup_username(target))

    async def _run_email(target: str) -> Any:
        from modules.email_osint import analyze_email
        return await analyze_email(target)

    async def _run_subdomains(target: str) -> Any:
        from modules.subdomain_recon import discover_subdomains
        return await discover_subdomains(target)

    async def _run_ip(target: str) -> Any:
        from modules.ip_lookup import lookup_ip
        return await lookup_ip(target)

    async def _run_web_recon(target: str) -> Any:
        from modules.scraper import scrape_target
        return await scrape_target(target)

    async def _run_geoint(target: str) -> Any:
        from modules.geoint import lookup_coords
        parts = [p.strip() for p in str(target).split(",")]
        if len(parts) != 2:
            return {}
        return await lookup_coords(parts[0], parts[1])

    async def _run_exif(target: str) -> Any:
        from modules.metadata_extractor import extract_metadata
        return extract_metadata(target)

    return {
        "username": _run_username,
        "email": _run_email,
        "subdomains": _run_subdomains,
        "ip": _run_ip,
        "web_recon": _run_web_recon,
        "scrape": _run_web_recon,
        "geoint": _run_geoint,
        "exif": _run_exif,
    }


def extract_pivot_candidates(
    module: str,
    target: str,
    session: ScanSession,
    *,
    max_per_type: int = PIVOT_MAX_PER_TYPE,
) -> list[tuple[str, str, str]]:
    """
    Bir tarama oturumundan sonraki adımda tetiklenecek (modül, hedef, gerekçe)
    üçlülerini çıkarır.
    """
    candidates: list[tuple[str, str, str]] = []
    counts_by_mod: dict[str, int] = {}

    def _add(next_mod: str, next_target: str, reason: str) -> None:
        if counts_by_mod.get(next_mod, 0) >= max_per_type:
            return
        candidates.append((next_mod, next_target, reason))
        counts_by_mod[next_mod] = counts_by_mod.get(next_mod, 0) + 1

    mod = module.lower()

    for ent in session.entities:
        etype = ent.entity_type
        val = ent.value.strip()

        if etype == "email" and is_valid_email(val):
            if mod != "email" and not val.lower().endswith("@users.noreply.github.com"):
                _add("email", val, f"{module} çıktısında e-posta bulundu")

        elif etype == "ip" and is_valid_ip(val):
            if mod != "ip":
                _add("ip", val, f"{module} çıktısından IP çözümlendi")

        elif etype == "coordinates" and "," in val:
            if mod != "geoint":
                _add("geoint", val, f"{module} çıktısında GPS/konum koordinatı bulundu")

        elif etype == "domain" and is_valid_domain(val):
            clean_dom = sanitize_domain(val)
            if mod == "email":
                if clean_dom not in FREE_EMAIL_PROVIDERS:
                    _add("subdomains", clean_dom, "Kurumsal/özel e-posta alan adı")
            elif mod == "username":
                if clean_dom not in FREE_EMAIL_PROVIDERS:
                    _add("web_recon", f"https://{clean_dom}", "GitHub/profil bağlantılı alan adı")
            elif mod == "web_recon":
                _add("ip", clean_dom, "Web hedefinin IP ve ağ altyapısı")

    # E-posta analizinde bulunan olası GitHub kullanıcı adı veya yerel kullanıcı adı
    if mod == "email" and isinstance(session.raw_result, dict):
        services = session.raw_result.get("registered_services", {}) or {}
        gh_info = services.get("GitHub", {})
        if isinstance(gh_info, dict) and gh_info.get("registered"):
            details = str(gh_info.get("details", ""))
            if "@" in details:
                gh_user = details.split("@", 1)[1].split()[0].strip("),.")
                if gh_user:
                    _add("username", gh_user, "E-posta ile eşleşen GitHub profili")

    return candidates


async def run_pivot_pipeline(
    initial_module: str,
    initial_target: str,
    *,
    max_depth: int = PIVOT_MAX_DEPTH,
    max_per_type: int = PIVOT_MAX_PER_TYPE,
    runners: Optional[dict[str, ModuleRunner]] = None,
    initial_result: Any = None,
) -> PivotResult:
    """
    Başlangıç modülünden başlayarak döngü korumalı zincirleme (--pivot)
    OSINT taraması yürütür ve tüm varlıkları/kenarları tek oturumda birleştirir.
    """
    active_runners = runners if runners is not None else _default_runners()
    max_depth = max(0, min(int(max_depth), 4))  # Sert üst sınır: 4
    max_per_type = max(1, min(int(max_per_type), 15))

    master_session = ScanSession(
        target=initial_target,
        target_type="pivot",
        module=f"pivot:{initial_module}",
    )

    visited: set[tuple[str, str]] = set()
    queue: deque[PivotStep] = deque()
    queue.append(
        PivotStep(
            depth=0,
            module=initial_module,
            target=initial_target,
            trigger_reason="Başlangıç hedefi",
        )
    )

    executed_steps: list[PivotStep] = []
    module_outputs: dict[str, Any] = {}

    while queue:
        step = queue.popleft()
        norm_key = (step.module.lower(), step.target.strip().lower())
        if norm_key in visited:
            continue
        visited.add(norm_key)

        runner = active_runners.get(step.module.lower())
        if runner is None:
            step.status = "skipped"
            step.error = f"Modül bulunamadı: {step.module}"
            executed_steps.append(step)
            continue

        try:
            if step.depth == 0 and initial_result is not None:
                raw_out = initial_result
            else:
                raw_out = await runner(step.target)
        except Exception as exc:
            step.status = "error"
            step.error = str(exc)
            executed_steps.append(step)
            continue

        step.status = "completed"
        executed_steps.append(step)
        module_outputs[f"{step.module}:{step.target}"] = raw_out

        sub_session = build_scan_session(step.module, step.target, raw_out)
        if step.depth == 0:
            master_session.target_type = sub_session.target_type

        # Alt oturumun varlık, bulgu ve kenarlarını ana oturumda birleştir
        for ent in sub_session.entities:
            master_session.add_entity(ent)
        for fnd in sub_session.findings:
            master_session.add_finding(fnd)
        for edge in sub_session.edges:
            master_session.add_edge(edge)

        # Üst hedef ile pivot hedefi arasında açık PIVOT_TO kenarı ekle
        if step.parent_target and step.parent_type:
            master_session.add_edge(
                Edge(
                    source_type=step.parent_type,
                    source_value=step.parent_target,
                    target_type=sub_session.target_type,
                    target_value=step.target,
                    edge_type="PIVOTED_TO",
                    confidence=evaluate_confidence("multi_source_passive", reason=step.trigger_reason),
                    source=f"pivot:{step.module}",
                )
            )

        if step.depth < max_depth:
            next_items = extract_pivot_candidates(
                step.module, step.target, sub_session, max_per_type=max_per_type
            )
            for next_mod, next_target, reason in next_items:
                next_key = (next_mod.lower(), next_target.strip().lower())
                if next_key not in visited:
                    queue.append(
                        PivotStep(
                            depth=step.depth + 1,
                            module=next_mod,
                            target=next_target,
                            trigger_reason=reason,
                            parent_target=step.target,
                            parent_type=sub_session.target_type,
                        )
                    )

    master_session.raw_result = module_outputs
    master_session.summary = {
        "pivot_steps": len(executed_steps),
        "max_depth": max_depth,
        "entities_count": len(master_session.entities),
        "findings_count": len(master_session.findings),
        "edges_count": len(master_session.edges),
    }

    return PivotResult(
        root_module=initial_module,
        root_target=initial_target,
        session=master_session,
        steps=executed_steps,
        module_outputs=module_outputs,
    )


def display_pivot_summary(result: PivotResult) -> None:
    """--pivot zincirleme tarama akışını Rich tablosuyla özetler."""
    table = Table(
        title=f"DIOSINT --pivot Korelasyon Zinciri ({result.root_module}: {result.root_target})",
        border_style="#d946ef",
    )
    table.add_column("Derinlik", justify="center", style="bold #ec4899", width=10)
    table.add_column("Modül", style="cyan", width=14)
    table.add_column("Hedef", style="white")
    table.add_column("Tetikleyici Gerekçe", style="dim")
    table.add_column("Durum", width=12)

    for s in result.steps:
        st_badge = (
            "[bold green]TAMAM[/bold green]"
            if s.status == "completed"
            else f"[bold red]HATA[/bold red]"
            if s.status == "error"
            else "[yellow]ATLANDI[/yellow]"
        )
        table.add_row(str(s.depth), s.module, s.target, s.trigger_reason, st_badge)

    console.print(table)
    summary_text = (
        f"[bold cyan]Tarama Kimliği:[/] {result.session.scan_id}\n"
        f"[bold green]Toplam Varlık:[/] {len(result.session.entities)}  |  "
        f"[bold yellow]Bulgu:[/] {len(result.session.findings)}  |  "
        f"[bold magenta]İlişki Kenarı:[/] {len(result.session.edges)}"
    )
    console.print(Panel(summary_text, title="Birleştirilmiş Korelasyon Özeti", border_style="cyan"))
    console.print()
