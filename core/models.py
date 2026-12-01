"""
core/models.py — Normalize Edilmiş OSINT Veri Modelleri + Evidence Ledger (v4.2)
================================================================================
Tüm modüllerin ürettiği bulguları, varlıkları, ilişkileri, Kanıt İzini
(EvidenceRecord / Evidence Ledger) ve tarama oturumlarını standart şemada
temsil eder.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class ConfidenceLevel(str, Enum):
    """Standart OSINT güven düzeyi etiketleri."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass
class ConfidenceScore:
    """Her bulgu, varlık ve ilişki için standart güven puanı ve gerekçesi."""

    level: ConfidenceLevel = ConfidenceLevel.MEDIUM
    score: float = 0.60
    reason: str = "Standart pasif gözlem"

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level.value if isinstance(self.level, ConfidenceLevel) else str(self.level),
            "score": round(float(self.score), 3),
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, data: Optional[dict[str, Any]]) -> "ConfidenceScore":
        if not data:
            return cls()
        raw_level = str(data.get("level", "MEDIUM")).upper()
        try:
            level = ConfidenceLevel(raw_level)
        except ValueError:
            level = ConfidenceLevel.MEDIUM
        return cls(
            level=level,
            score=float(data.get("score", 0.60)),
            reason=str(data.get("reason", "")),
        )


@dataclass
class EvidenceRecord:
    """
    Evidence Ledger (Kanıt İzi) kaydı:
    Bir varlığın, bulgunun veya grafik kenarının hangi kaynaktan, hangi yöntemle,
    ne zaman, hangi ham veriye ve güven gerekçesine dayanarak üretildiğini belgeler.
    """

    source: str
    method: str
    raw_data: Any
    confidence_reason: str = ""
    query_target: str = ""
    collected_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    evidence_id: str = field(default_factory=lambda: f"ev_{uuid.uuid4().hex[:10]}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "method": self.method,
            "query_target": self.query_target,
            "collected_at": self.collected_at,
            "raw_data": self.raw_data,
            "confidence_reason": self.confidence_reason,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceRecord":
        return cls(
            evidence_id=str(data.get("evidence_id") or f"ev_{uuid.uuid4().hex[:10]}"),
            source=str(data.get("source", "diosint")),
            method=str(data.get("method", "passive_lookup")),
            query_target=str(data.get("query_target", "")),
            collected_at=str(data.get("collected_at") or datetime.now(timezone.utc).isoformat()),
            raw_data=data.get("raw_data"),
            confidence_reason=str(data.get("confidence_reason", "")),
        )


@dataclass
class Entity:
    """Tarama sırasında çıkarılan normalize edilmiş varlık (domain, ip, email, vb.)."""

    entity_type: str
    value: str
    normalized_value: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    confidence: ConfidenceScore = field(default_factory=ConfidenceScore)
    source: str = "diosint"
    evidence: list[EvidenceRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.entity_type = self.entity_type.strip().lower()
        self.value = str(self.value).strip()
        if not self.normalized_value:
            self.normalized_value = self.value.lower()

    @property
    def identity_key(self) -> tuple[str, str]:
        return (self.entity_type, self.normalized_value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_type": self.entity_type,
            "value": self.value,
            "normalized_value": self.normalized_value,
            "attributes": self.attributes,
            "confidence": self.confidence.to_dict(),
            "source": self.source,
            "evidence": [ev.to_dict() for ev in self.evidence],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Entity":
        return cls(
            entity_type=data["entity_type"],
            value=data["value"],
            normalized_value=data.get("normalized_value", ""),
            attributes=dict(data.get("attributes") or {}),
            confidence=ConfidenceScore.from_dict(data.get("confidence")),
            source=data.get("source", "diosint"),
            evidence=[EvidenceRecord.from_dict(ev) for ev in (data.get("evidence") or [])],
        )


@dataclass
class Finding:
    """Tarama sırasında tespit edilen güvenlik veya istihbarat bulgusu."""

    category: str
    key: str
    value: Any
    severity: str = "info"
    confidence: ConfidenceScore = field(default_factory=ConfidenceScore)
    source: str = "diosint"
    details: dict[str, Any] = field(default_factory=dict)
    evidence: list[EvidenceRecord] = field(default_factory=list)

    @property
    def identity_key(self) -> tuple[str, str]:
        return (self.category.lower(), self.key.lower())

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "key": self.key,
            "value": self.value,
            "severity": self.severity,
            "confidence": self.confidence.to_dict(),
            "source": self.source,
            "details": self.details,
            "evidence": [ev.to_dict() for ev in self.evidence],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            category=data["category"],
            key=data["key"],
            value=data.get("value"),
            severity=data.get("severity", "info"),
            confidence=ConfidenceScore.from_dict(data.get("confidence")),
            source=data.get("source", "diosint"),
            details=dict(data.get("details") or {}),
            evidence=[EvidenceRecord.from_dict(ev) for ev in (data.get("evidence") or [])],
        )


@dataclass
class Edge:
    """İki varlık arasındaki yönlü/anlamlı ilişki (grafik kenarı + kanıt izi)."""

    source_type: str
    source_value: str
    target_type: str
    target_value: str
    edge_type: str = "RELATED_TO"
    confidence: ConfidenceScore = field(default_factory=ConfidenceScore)
    source: str = "diosint"
    attributes: dict[str, Any] = field(default_factory=dict)
    evidence: list[EvidenceRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.source_type = self.source_type.strip().lower()
        self.source_value = str(self.source_value).strip()
        self.target_type = self.target_type.strip().lower()
        self.target_value = str(self.target_value).strip()
        self.edge_type = self.edge_type.strip().upper()

    @property
    def identity_key(self) -> tuple[str, str, str, str, str]:
        return (
            self.source_type,
            self.source_value.lower(),
            self.edge_type,
            self.target_type,
            self.target_value.lower(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_type": self.source_type,
            "source_value": self.source_value,
            "target_type": self.target_type,
            "target_value": self.target_value,
            "edge_type": self.edge_type,
            "confidence": self.confidence.to_dict(),
            "source": self.source,
            "attributes": self.attributes,
            "evidence": [ev.to_dict() for ev in self.evidence],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Edge":
        return cls(
            source_type=data["source_type"],
            source_value=data["source_value"],
            target_type=data["target_type"],
            target_value=data["target_value"],
            edge_type=data.get("edge_type", "RELATED_TO"),
            confidence=ConfidenceScore.from_dict(data.get("confidence")),
            source=data.get("source", "diosint"),
            attributes=dict(data.get("attributes") or {}),
            evidence=[EvidenceRecord.from_dict(ev) for ev in (data.get("evidence") or [])],
        )


def new_scan_id() -> str:
    """Benzersiz, okunabilir tarama kimliği üretir."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    return f"scan_{ts}_{uuid.uuid4().hex[:8]}"


@dataclass
class ScanSession:
    """Tek bir (veya pivot/vaka zincirli) tarama oturumunun tam kaydı."""

    target: str
    target_type: str
    module: str
    scan_id: str = field(default_factory=new_scan_id)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    status: str = "completed"
    summary: dict[str, Any] = field(default_factory=dict)
    raw_result: Any = field(default_factory=dict)
    entities: list[Entity] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)

    def add_entity(self, entity: Entity) -> None:
        """Varlığı ve kanıt izlerini tekilleştirerek oturuma ekler."""
        for idx, existing in enumerate(self.entities):
            if existing.identity_key == entity.identity_key:
                merged_attrs = {**existing.attributes, **entity.attributes}
                merged_ev = existing.evidence + [
                    ev for ev in entity.evidence if ev.evidence_id not in {x.evidence_id for x in existing.evidence}
                ]
                if entity.confidence.score >= existing.confidence.score:
                    entity.attributes = merged_attrs
                    entity.evidence = merged_ev
                    self.entities[idx] = entity
                else:
                    existing.attributes = merged_attrs
                    existing.evidence = merged_ev
                return
        self.entities.append(entity)

    def add_finding(self, finding: Finding) -> None:
        """Bulguyu ve kanıt izini tekilleştirerek ekler."""
        for idx, existing in enumerate(self.findings):
            if existing.identity_key == finding.identity_key and existing.source == finding.source:
                merged_ev = existing.evidence + [
                    ev for ev in finding.evidence if ev.evidence_id not in {x.evidence_id for x in existing.evidence}
                ]
                finding.evidence = merged_ev
                self.findings[idx] = finding
                return
        self.findings.append(finding)

    def add_edge(self, edge: Edge) -> None:
        """İlişki kenarını ve kanıt izini tekilleştirerek ekler."""
        for idx, existing in enumerate(self.edges):
            if existing.identity_key == edge.identity_key:
                merged_attrs = {**existing.attributes, **edge.attributes}
                merged_ev = existing.evidence + [
                    ev for ev in edge.evidence if ev.evidence_id not in {x.evidence_id for x in existing.evidence}
                ]
                if edge.confidence.score >= existing.confidence.score:
                    edge.attributes = merged_attrs
                    edge.evidence = merged_ev
                    self.edges[idx] = edge
                else:
                    existing.attributes = merged_attrs
                    existing.evidence = merged_ev
                return
        self.edges.append(edge)

    def evidence_ledger(self) -> list[dict[str, Any]]:
        """Oturumdaki tüm varlık, bulgu ve kenarlardan birleşik Evidence Ledger listesi üretir."""
        ledger: list[dict[str, Any]] = []
        for ent in self.entities:
            for ev in ent.evidence:
                ledger.append({"subject_kind": "entity", "subject": f"{ent.entity_type}:{ent.value}", **ev.to_dict()})
        for fnd in self.findings:
            for ev in fnd.evidence:
                ledger.append({"subject_kind": "finding", "subject": f"{fnd.category}:{fnd.key}", **ev.to_dict()})
        for edge in self.edges:
            for ev in edge.evidence:
                ledger.append(
                    {
                        "subject_kind": "edge",
                        "subject": f"{edge.source_value} -[{edge.edge_type}]-> {edge.target_value}",
                        **ev.to_dict(),
                    }
                )
        return ledger

    def to_dict(self) -> dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "target_type": self.target_type,
            "module": self.module,
            "timestamp": self.timestamp,
            "status": self.status,
            "summary": self.summary,
            "entities": [e.to_dict() for e in self.entities],
            "findings": [f.to_dict() for f in self.findings],
            "edges": [edge.to_dict() for edge in self.edges],
            "evidence_ledger": self.evidence_ledger(),
            "raw_result": self.raw_result,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanSession":
        return cls(
            scan_id=data["scan_id"],
            target=data["target"],
            target_type=data.get("target_type", "unknown"),
            module=data.get("module", "unknown"),
            timestamp=data.get("timestamp", ""),
            status=data.get("status", "completed"),
            summary=dict(data.get("summary") or {}),
            raw_result=data.get("raw_result"),
            entities=[Entity.from_dict(e) for e in data.get("entities", [])],
            findings=[Finding.from_dict(f) for f in data.get("findings", [])],
            edges=[Edge.from_dict(edge) for edge in data.get("edges", [])],
        )
