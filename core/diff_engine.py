"""
core/diff_engine.py — Değişiklik Takibi (--diff) Karşılaştırma Motoru
======================================================================
Aynı hedef için mevcut tarama oturumu ile önceki tarama oturumunu
(son tarama veya belirtilen scan_id) karşılaştırır;
- added   : Yeni eklenen varlıklar ve bulgular (yeni subdomain, yeni profil vb.)
- removed : Kaybolan/eksilen kayıtlar
- changed : Değişen alanlar (SSL sertifikası, IP değişimi, güvenlik skoru, DMARC vb.)
bilgilerini yapılandırılmış rapor ve Rich tablosu olarak sunar.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from rich.panel import Panel
from rich.table import Table

from config import console
from core.models import ScanSession


@dataclass
class DiffReport:
    """İki tarama oturumu arasındaki farkların standart temsili."""

    target: str
    module: str
    baseline_scan_id: str
    baseline_timestamp: str
    current_scan_id: str
    current_timestamp: str
    added: list[dict[str, Any]] = field(default_factory=list)
    removed: list[dict[str, Any]] = field(default_factory=list)
    changed: list[dict[str, Any]] = field(default_factory=list)
    unchanged_count: int = 0

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "module": self.module,
            "baseline_scan_id": self.baseline_scan_id,
            "baseline_timestamp": self.baseline_timestamp,
            "current_scan_id": self.current_scan_id,
            "current_timestamp": self.current_timestamp,
            "has_changes": self.has_changes,
            "counts": {
                "added": len(self.added),
                "removed": len(self.removed),
                "changed": len(self.changed),
                "unchanged": self.unchanged_count,
            },
            "added": self.added,
            "removed": self.removed,
            "changed": self.changed,
        }


def _diff_dicts(old: dict[str, Any], new: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """İki özellik sözlüğü arasındaki alan bazlı değişiklikleri bulur."""
    changes: dict[str, dict[str, Any]] = {}
    all_keys = set(old.keys()) | set(new.keys())
    for k in sorted(all_keys):
        ov = old.get(k)
        nv = new.get(k)
        # Liste sırası önemsiz karşılaştırma (hashable elemanlar için)
        if isinstance(ov, list) and isinstance(nv, list):
            try:
                if sorted(ov, key=str) == sorted(nv, key=str):
                    continue
            except Exception:
                pass
        if ov != nv:
            changes[k] = {"old": ov, "new": nv}
    return changes


def compare_scans(baseline: ScanSession, current: ScanSession) -> DiffReport:
    """Önceki (baseline) ve yeni (current) tarama oturumlarını karşılaştırır."""
    report = DiffReport(
        target=current.target,
        module=current.module,
        baseline_scan_id=baseline.scan_id,
        baseline_timestamp=baseline.timestamp,
        current_scan_id=current.scan_id,
        current_timestamp=current.timestamp,
    )

    # 1. Varlık (Entity) karşılaştırması
    base_entities = {e.identity_key: e for e in baseline.entities}
    curr_entities = {e.identity_key: e for e in current.entities}

    for key, ent in curr_entities.items():
        if key not in base_entities:
            report.added.append(
                {
                    "kind": "entity",
                    "type": ent.entity_type,
                    "value": ent.value,
                    "source": ent.source,
                    "confidence": ent.confidence.to_dict(),
                }
            )
        else:
            old_ent = base_entities[key]
            attr_changes = _diff_dicts(old_ent.attributes, ent.attributes)
            if attr_changes:
                report.changed.append(
                    {
                        "kind": "entity",
                        "type": ent.entity_type,
                        "key": ent.value,
                        "changes": attr_changes,
                    }
                )
            else:
                report.unchanged_count += 1

    for key, old_ent in base_entities.items():
        if key not in curr_entities:
            report.removed.append(
                {
                    "kind": "entity",
                    "type": old_ent.entity_type,
                    "value": old_ent.value,
                    "source": old_ent.source,
                    "confidence": old_ent.confidence.to_dict(),
                }
            )

    # 2. Bulgu (Finding) karşılaştırması (SSL sertifikası, DNS, security score vb.)
    base_findings = {f.identity_key: f for f in baseline.findings}
    curr_findings = {f.identity_key: f for f in current.findings}

    for key, fnd in curr_findings.items():
        if key not in base_findings:
            report.added.append(
                {
                    "kind": "finding",
                    "type": fnd.category,
                    "value": f"{fnd.key}: {fnd.value}",
                    "severity": fnd.severity,
                    "source": fnd.source,
                    "confidence": fnd.confidence.to_dict(),
                }
            )
        else:
            old_fnd = base_findings[key]
            if isinstance(old_fnd.value, dict) and isinstance(fnd.value, dict):
                val_changes = _diff_dicts(old_fnd.value, fnd.value)
                if val_changes:
                    report.changed.append(
                        {
                            "kind": "finding",
                            "type": fnd.category,
                            "key": fnd.key,
                            "changes": val_changes,
                        }
                    )
                else:
                    report.unchanged_count += 1
            elif old_fnd.value != fnd.value or old_fnd.severity != fnd.severity:
                changes: dict[str, dict[str, Any]] = {}
                if old_fnd.value != fnd.value:
                    changes["value"] = {"old": old_fnd.value, "new": fnd.value}
                if old_fnd.severity != fnd.severity:
                    changes["severity"] = {"old": old_fnd.severity, "new": fnd.severity}
                report.changed.append(
                    {
                        "kind": "finding",
                        "type": fnd.category,
                        "key": fnd.key,
                        "changes": changes,
                    }
                )
            else:
                report.unchanged_count += 1

    for key, old_fnd in base_findings.items():
        if key not in curr_findings:
            report.removed.append(
                {
                    "kind": "finding",
                    "type": old_fnd.category,
                    "value": f"{old_fnd.key}: {old_fnd.value}",
                    "severity": old_fnd.severity,
                    "source": old_fnd.source,
                }
            )

    # 3. İlişki (Edge) karşılaştırması — örn. domain -> IP değişimi
    base_edges = {e.identity_key: e for e in baseline.edges}
    curr_edges = {e.identity_key: e for e in current.edges}
    for key, edge in curr_edges.items():
        if key not in base_edges:
            report.added.append(
                {
                    "kind": "edge",
                    "type": edge.edge_type,
                    "value": f"{edge.source_value} -[{edge.edge_type}]-> {edge.target_value}",
                    "source": edge.source,
                }
            )
    for key, old_edge in base_edges.items():
        if key not in curr_edges:
            report.removed.append(
                {
                    "kind": "edge",
                    "type": old_edge.edge_type,
                    "value": f"{old_edge.source_value} -[{old_edge.edge_type}]-> {old_edge.target_value}",
                    "source": old_edge.source,
                }
            )

    return report


def display_diff_report(diff: DiffReport) -> None:
    """DiffReport sonucunu renkli Rich panel ve tablolarıyla ekrana yazdırır."""
    header = (
        f"[bold cyan]Hedef:[/] {diff.target}  |  [bold cyan]Modül:[/] {diff.module}\n"
        f"[dim]Önceki Tarama:[/] {diff.baseline_scan_id} ({diff.baseline_timestamp[:19]})\n"
        f"[dim]Güncel Tarama:[/] {diff.current_scan_id} ({diff.current_timestamp[:19]})\n\n"
        f"[bold green]+ Eklenen: {len(diff.added)}[/]   "
        f"[bold red]- Eksilen: {len(diff.removed)}[/]   "
        f"[bold yellow]~ Değişen: {len(diff.changed)}[/]   "
        f"[dim]= Değişmeyen: {diff.unchanged_count}[/]"
    )
    console.print(Panel(header, title="DIOSINT --diff Değişiklik Özeti", border_style="magenta"))

    if not diff.has_changes:
        console.print("[green]Önceki taramaya göre herhangi bir değişiklik tespit edilmedi.[/green]\n")
        return

    table = Table(title="Tespit Edilen Farklılıklar", border_style="#d946ef")
    table.add_column("Durum", width=12)
    table.add_column("Tür", style="cyan", width=18)
    table.add_column("Kayıt / Detay", style="white")

    for item in diff.added:
        table.add_row("[bold green]+ EKLENDİ[/bold green]", f"{item['kind']}:{item['type']}", str(item["value"]))

    for item in diff.removed:
        table.add_row("[bold red]- EKSİLDİ[/bold red]", f"{item['kind']}:{item['type']}", str(item["value"]))

    for item in diff.changed:
        details = "; ".join(
            f"{k}: {v['old']} -> {v['new']}" for k, v in (item.get("changes") or {}).items()
        )
        table.add_row(
            "[bold yellow]~ DEĞİŞTİ[/bold yellow]",
            f"{item['kind']}:{item['type']}",
            f"{item['key']} ({details})",
        )

    console.print(table)
    console.print()
