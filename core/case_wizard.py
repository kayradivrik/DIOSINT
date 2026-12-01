"""
core/case_wizard.py — Cyber Security Mode (Rehberli Vaka & Korelasyon Motoru)
=============================================================================
Yetkili güvenlik araştırması / olay müdahalesi / tehdit profilleme vakalarında
kullanıcıdan bildiği tüm göstergeleri sırayla alır (bilinmeyenler Enter ile
geçilir), her gösterge için ilgili pasif modülleri çalıştırır, çapraz
korelasyon (--pivot) kurar ve tüm bulguları Kanıt İzi (Evidence Ledger) ile
tek bir birleşik ScanSession dosyasında toplar.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional

from rich.panel import Panel
from rich.prompt import Prompt
from rich.table import Table

from config import console
from core.confidence import evaluate_confidence
from core.models import Edge, Entity, EvidenceRecord, ScanSession
from core.normalizer import build_scan_session
from core.pivot_engine import run_pivot_pipeline
from utils.i18n import get_language, t
from utils.validators import sanitize_domain

ModuleRunner = Callable[[str], Awaitable[Any]]


@dataclass
class CaseSeeds:
    """Kullanıcının Cyber Security Mode sihirbazında girdiği başlangıç göstergeleri."""

    case_name: str = "case_investigation"
    subject_name: str = ""
    usernames: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    coordinates: list[str] = field(default_factory=list)
    evidence_files: list[str] = field(default_factory=list)

    def has_any_seed(self) -> bool:
        return bool(
            self.usernames
            or self.emails
            or self.domains
            or self.ips
            or self.phones
            or self.coordinates
            or self.evidence_files
        )


def _split_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def collect_case_seeds_interactive() -> CaseSeeds:
    """Adım adım rehberli sihirbaz — bilinmeyen her alan Enter ile atlanabilir."""
    is_en = get_language() == "en"
    console.print(Panel(t("case_intro"), title=t("case_title"), border_style="cyan"))

    case_name = Prompt.ask(
        "[bold white]Case / Reference ID (Enter to auto-name)[/bold white]" if is_en else "[bold white]Vaka / Referans Adı (boş = otomatik)[/bold white]",
        default="cyber_case",
    ).strip() or "cyber_case"

    subject_name = Prompt.ask(
        "[bold white]Subject / Organization Name (Enter to skip)[/bold white]" if is_en else "[bold white]Hedef / Kurum / Kod Adı (yoksa Enter)[/bold white]",
        default="",
    ).strip()

    usernames = _split_csv(
        Prompt.ask(
            "[bold white]Known Username(s) (comma-separated, Enter to skip)[/bold white]" if is_en else "[bold white]Bilinen Kullanıcı Ad(lar)ı (virgülle, yoksa Enter)[/bold white]",
            default="",
        )
    )
    emails = _split_csv(
        Prompt.ask(
            "[bold white]Known Email(s) (comma-separated, Enter to skip)[/bold white]" if is_en else "[bold white]Bilinen E-posta Adres(ler)i (virgülle, yoksa Enter)[/bold white]",
            default="",
        )
    )
    domains = _split_csv(
        Prompt.ask(
            "[bold white]Known Domain(s) / Website(s) (comma-separated, Enter to skip)[/bold white]" if is_en else "[bold white]Bilinen Domain / Web Site(ler)i (virgülle, yoksa Enter)[/bold white]",
            default="",
        )
    )
    ips = _split_csv(
        Prompt.ask(
            "[bold white]Known IP Address(es) (comma-separated, Enter to skip)[/bold white]" if is_en else "[bold white]Bilinen IP Adres(ler)i (virgülle, yoksa Enter)[/bold white]",
            default="",
        )
    )
    phones = _split_csv(
        Prompt.ask(
            "[bold white]Known Phone Number(s) (e.g. +90532..., Enter to skip)[/bold white]" if is_en else "[bold white]Bilinen Telefon Numara(lar)ı (örn. +90532..., yoksa Enter)[/bold white]",
            default="",
        )
    )
    coords = _split_csv(
        Prompt.ask(
            "[bold white]Known Coordinates lat,lon (Enter to skip)[/bold white]" if is_en else "[bold white]Bilinen Koordinat enlem,boylam (yoksa Enter)[/bold white]",
            default="",
        )
    )
    # Koordinat tek çift olarak girildiyse ('41.0,28.9') tekrar birleştir
    normalized_coords: list[str] = []
    if len(coords) == 2 and "," not in coords[0] and "," not in coords[1]:
        normalized_coords = [f"{coords[0]},{coords[1]}"]
    else:
        normalized_coords = [c for c in coords if "," in c]

    files = _split_csv(
        Prompt.ask(
            "[bold white]Evidence File Path(s) (JPG/PDF/DOCX/XLSX, Enter to skip)[/bold white]" if is_en else "[bold white]Kanıt Dosya Yolu (JPG/PDF/DOCX/XLSX, yoksa Enter)[/bold white]",
            default="",
        )
    )

    return CaseSeeds(
        case_name=case_name,
        subject_name=subject_name,
        usernames=usernames,
        emails=emails,
        domains=domains,
        ips=ips,
        phones=phones,
        coordinates=normalized_coords,
        evidence_files=[f.strip("\"'") for f in files],
    )


def _default_case_runners() -> dict[str, ModuleRunner]:
    async def _username(t_val: str) -> Any:
        from modules.username_lookup import lookup_username, to_dict_list
        return to_dict_list(await lookup_username(t_val, show_progress=False))

    async def _email(t_val: str) -> Any:
        from modules.email_osint import analyze_email
        return await analyze_email(t_val)

    async def _subdomains(t_val: str) -> Any:
        from modules.subdomain_recon import discover_subdomains
        return await discover_subdomains(t_val)

    async def _rdap(t_val: str) -> Any:
        from modules.rdap_lookup import lookup_rdap
        return await lookup_rdap(t_val, display=False)

    async def _web(t_val: str) -> Any:
        from modules.scraper import scrape_target
        return await scrape_target(t_val)

    async def _ip(t_val: str) -> Any:
        from modules.ip_lookup import lookup_ip
        return await lookup_ip(t_val)

    async def _phone(t_val: str) -> Any:
        from modules.phone_lookup import analyze_phone
        return analyze_phone(t_val, display=False)

    async def _geoint(t_val: str) -> Any:
        from modules.geoint import lookup_coords
        parts = [p.strip() for p in t_val.split(",")]
        return await lookup_coords(parts[0], parts[1]) if len(parts) == 2 else {}

    async def _exif(t_val: str) -> Any:
        from modules.metadata_extractor import extract_metadata
        return extract_metadata(t_val)

    return {
        "username": _username,
        "email": _email,
        "subdomains": _subdomains,
        "rdap": _rdap,
        "web_recon": _web,
        "ip": _ip,
        "phone": _phone,
        "geoint": _geoint,
        "exif": _exif,
    }


async def run_cyber_case(
    seeds: CaseSeeds,
    *,
    max_pivot_depth: int = 1,
    runners: Optional[dict[str, ModuleRunner]] = None,
) -> tuple[ScanSession, dict[str, Any]]:
    """
    Tüm başlangıç göstergelerini ilgili pasif modüllerle tarar, --pivot ile
    genişletir ve çapraz eşleşmeleri (cross-correlations) Evidence Ledger ile
    birleştirir.
    """
    active_runners = runners if runners is not None else _default_case_runners()
    max_pivot_depth = max(0, min(3, int(max_pivot_depth)))
    root_label = seeds.subject_name or seeds.case_name
    master = ScanSession(
        target=root_label,
        target_type="case",
        module=f"cyber_case:{seeds.case_name}",
    )

    root_conf = evaluate_confidence("api_verified", reason="Cyber Security Mode vaka başlangıç kök düğümü")
    root_ev = EvidenceRecord(
        source="cyber_case_wizard",
        method="analyst_seed_input",
        query_target=root_label,
        raw_data={
            "case_name": seeds.case_name,
            "subject_name": seeds.subject_name,
            "seed_counts": {
                "usernames": len(seeds.usernames),
                "emails": len(seeds.emails),
                "domains": len(seeds.domains),
                "ips": len(seeds.ips),
                "phones": len(seeds.phones),
                "coordinates": len(seeds.coordinates),
                "files": len(seeds.evidence_files),
            },
        },
        confidence_reason=root_conf.reason,
    )
    master.add_entity(Entity("case", root_label, confidence=root_conf, source="cyber_case", evidence=[root_ev]))

    jobs: list[tuple[str, str, str]] = []
    for u in seeds.usernames:
        jobs.append(("username", u, "username"))
    for em in seeds.emails:
        jobs.append(("email", em, "email"))
    for dom in seeds.domains:
        clean_d = sanitize_domain(dom)
        jobs.append(("rdap", clean_d, "domain"))
        jobs.append(("subdomains", clean_d, "domain"))
        jobs.append(("web_recon", dom if dom.startswith(("http://", "https://")) else f"https://{clean_d}", "domain"))
    for ip_val in seeds.ips:
        jobs.append(("ip", ip_val, "ip"))
    for ph in seeds.phones:
        jobs.append(("phone", ph, "phone"))
    for coord in seeds.coordinates:
        jobs.append(("geoint", coord, "coordinates"))
    for fpath in seeds.evidence_files:
        jobs.append(("exif", fpath, "file"))

    entity_seen_sources: dict[tuple[str, str], set[str]] = {}
    step_logs: list[dict[str, Any]] = []
    raw_outputs: dict[str, Any] = {}

    for mod, tgt, seed_type in jobs:
        try:
            if mod in ("username", "email", "subdomains", "ip", "exif") and max_pivot_depth > 0:
                piv = await asyncio.wait_for(
                    run_pivot_pipeline(mod, tgt, max_depth=max_pivot_depth, runners=active_runners),
                    timeout=45.0,
                )
                sub_session = piv.session
                raw_outputs[f"{mod}:{tgt}"] = piv.to_dict()
            else:
                fn = active_runners.get(mod)
                if fn is None:
                    continue
                out = await asyncio.wait_for(fn(tgt), timeout=30.0)
                sub_session = build_scan_session(mod, tgt, out)
                raw_outputs[f"{mod}:{tgt}"] = out

            step_logs.append(
                {
                    "module": mod,
                    "target": tgt,
                    "status": "completed",
                    "entities": len(sub_session.entities),
                    "findings": len(sub_session.findings),
                }
            )

            # Vaka kök düğümünü başlangıç göstergesine bağla
            seed_edge_ev = EvidenceRecord(
                source="cyber_case_wizard",
                method=f"case_seed:{mod}",
                query_target=tgt,
                raw_data={"seed_type": seed_type, "seed_value": tgt},
                confidence_reason="Analist tarafından vakaya eklenen başlangıç göstergesi",
            )
            master.add_edge(
                Edge(
                    "case",
                    root_label,
                    seed_type,
                    tgt if seed_type != "domain" else sanitize_domain(tgt),
                    "CASE_SEED",
                    root_conf,
                    source="cyber_case",
                    evidence=[seed_edge_ev],
                )
            )

            job_tag = f"{mod}:{tgt}"
            for ent in sub_session.entities:
                entity_seen_sources.setdefault(ent.identity_key, set()).add(job_tag)
                master.add_entity(ent)
            for fnd in sub_session.findings:
                master.add_finding(fnd)
            for edge in sub_session.edges:
                master.add_edge(edge)

        except Exception as exc:
            step_logs.append({"module": mod, "target": tgt, "status": "error", "error": str(exc)})

    # Çapraz korelasyonlar: 2+ farklı modül/gösterge tarafından bağımsız doğrulanan varlıklar
    cross_correlations: list[dict[str, Any]] = []
    for ent in master.entities:
        seen_in = sorted(entity_seen_sources.get(ent.identity_key, set()))
        if len(seen_in) >= 2:
            boosted = evaluate_confidence(
                "multi_source_passive",
                corroborating_sources=len(seen_in) + 1,
                reason=f"Çapraz korelasyon: {len(seen_in)} bağımsız gösterge akışında ortak bulundu ({', '.join(seen_in[:4])})",
            )
            ent.confidence = boosted
            ent.evidence.append(
                EvidenceRecord(
                    source="cyber_case_correlator",
                    method="cross_seed_correlation",
                    query_target=ent.value,
                    raw_data={"corroborated_by_jobs": seen_in},
                    confidence_reason=boosted.reason,
                )
            )
            cross_correlations.append(
                {
                    "entity_type": ent.entity_type,
                    "value": ent.value,
                    "matched_streams": seen_in,
                    "confidence": boosted.to_dict(),
                }
            )

    master.raw_result = {"steps": step_logs, "cross_correlations": cross_correlations, "outputs": raw_outputs}
    master.summary = {
        "case_name": seeds.case_name,
        "subject": root_label,
        "jobs_executed": len(step_logs),
        "cross_correlations": len(cross_correlations),
        "entities_count": len(master.entities),
        "findings_count": len(master.findings),
        "edges_count": len(master.edges),
        "evidence_count": len(master.evidence_ledger()),
    }
    return master, {"steps": step_logs, "cross_correlations": cross_correlations}


def display_case_dossier(session: ScanSession, meta: dict[str, Any]) -> None:
    """Cyber Security Mode birleşik vaka ve çapraz korelasyon dosyasını gösterir."""
    table = Table(title=f"Cyber Security Case Dossier — {session.target}", border_style="cyan")
    table.add_column("Modül", style="cyan")
    table.add_column("Gösterge", style="white")
    table.add_column("Durum", width=12)
    table.add_column("Varlık / Bulgu", justify="center")
    for s in meta.get("steps", []):
        st = "[green]OK[/green]" if s["status"] == "completed" else f"[red]HATA[/red]"
        table.add_row(s["module"], s["target"], st, f"{s.get('entities', 0)} / {s.get('findings', 0)}")
    console.print(table)

    corrs = meta.get("cross_correlations", [])
    if corrs:
        ct = Table(title=f"Çapraz Korelasyon Eşleşmeleri ({len(corrs)})", border_style="green")
        ct.add_column("Tip", style="bold cyan")
        ct.add_column("Ortak Varlık", style="bold white")
        ct.add_column("Doğrulayan Akışlar", style="green")
        for c in corrs:
            ct.add_row(c["entity_type"], c["value"], ", ".join(c["matched_streams"]))
        console.print(ct)

    console.print(
        Panel(
            f"[bold cyan]Scan ID:[/] {session.scan_id}\n"
            f"[bold green]Varlık:[/] {len(session.entities)}  |  "
            f"[bold yellow]Bulgu:[/] {len(session.findings)}  |  "
            f"[bold magenta]Kenar:[/] {len(session.edges)}  |  "
            f"[bold white]Kanıt İzi (Evidence Ledger):[/] {len(session.evidence_ledger())}",
            title="Birleştirilmiş İstihbarat Özeti",
            border_style="#d946ef",
        )
    )
