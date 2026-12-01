"""
core/models.py — Normalize Edilmiş OSINT Veri Modelleri
=======================================================
Tüm modüllerin ürettiği bulguları, varlıkları, ilişkileri ve tarama
oturumlarını standart bir şemada temsil eder. SQLite kalıcı katmanı,
--diff karşılaştırma motoru, --pivot korelasyonu, NetworkX grafiği ve
STIX 2.1 / MISP / GraphML dışa aktarıcıları bu modelleri kullanır.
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
class Entity:
    """Tarama sırasında çıkarılan normalize edilmiş varlık (domain, ip, email, vb.)."""

    entity_type: str
    value: str
    normalized_value: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    confidence: ConfidenceScore = field(default_factory=ConfidenceScore)
    source: str = "diosint"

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
        )


@dataclass
class Finding:
    """Tarama sırasında tespit edilen güvenlik veya istihbarat bulgusu."""

    category: str
    key: str
    value: Any
    severity: str = "info"  # info | low | medium | high | critical
    confidence: ConfidenceScore = field(default_factory=ConfidenceScore)
    source: str = "diosint"
    details: dict[str, Any] = field(default_factory=dict)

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
        )


@dataclass
class Edge:
    """İki varlık arasındaki yönlü/anlamlı ilişki (grafik kenarı)."""

    source_type: str
    source_value: str
    target_type: str
    target_value: str
    edge_type: str = "RELATED_TO"
    confidence: ConfidenceScore = field(default_factory=ConfidenceScore)
    source: str = "diosint"
    attributes: dict[str, Any] = field(default_factory=dict)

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
        )


def new_scan_id() -> str:
    """Benzersiz, okunabilir tarama kimliği üretir."""
    ts = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    return f"scan_{ts}_{uuid.uuid4().hex[:8]}"


@dataclass
class ScanSession:
    """Tek bir (veya pivot zincirli) tarama oturumunun tam kaydı."""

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
        """Varlığı tekilleştirerek oturuma ekler (daha yüksek güven skoru korunur)."""
        for idx, existing in enumerate(self.entities):
            if existing.identity_key == entity.identity_key:
                merged_attrs = {**existing.attributes, **entity.attributes}
                if entity.confidence.score >= existing.confidence.score:
                    entity.attributes = merged_attrs
                    self.entities[idx] = entity
                else:
                    existing.attributes = merged_attrs
                return
        self.entities.append(entity)

    def add_finding(self, finding: Finding) -> None:
        """Bulguyu tekilleştirerek ekler."""
        for idx, existing in enumerate(self.findings):
            if existing.identity_key == finding.identity_key and existing.source == finding.source:
                self.findings[idx] = finding
                return
        self.findings.append(finding)

    def add_edge(self, edge: Edge) -> None:
        """İlişki kenarını tekilleştirerek ekler."""
        for idx, existing in enumerate(self.edges):
            if existing.identity_key == edge.identity_key:
                merged_attrs = {**existing.attributes, **edge.attributes}
                if edge.confidence.score >= existing.confidence.score:
                    edge.attributes = merged_attrs
                    self.edges[idx] = edge
                else:
                    existing.attributes = merged_attrs
                return
        self.edges.append(edge)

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
