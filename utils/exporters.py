"""
utils/exporters.py — Standart Siber İstihbarat Dışa Aktarım Motoru
==================================================================
- STIX 2.1 uyumlu JSON Bundle (--export stix)
- MISP uyumlu Event/Attribute JSON (--export misp)
- Gephi / Neo4j uyumlu GraphML (--export graphml)
"""

from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import networkx as nx

from config import REPORTS_DIR
from core.models import Entity, ScanSession
from utils.validators import sanitize_filename

DIOSINT_NAMESPACE = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")


def _det_uuid(seed: str) -> str:
    """Deterministik UUIDv5 üretir (aynı varlık STIX/MISP içinde tutarlı kalır)."""
    return str(uuid.uuid5(DIOSINT_NAMESPACE, f"diosint:{seed}"))


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _entity_to_stix_object(ent: Entity, identity_id: str, created: str) -> dict[str, Any]:
    """DIOSINT Entity nesnesini STIX 2.1 SCO/SDO nesnesine dönüştürür."""
    etype = ent.entity_type.lower()
    val = ent.value
    conf_int = int(round(ent.confidence.score * 100))

    if etype in ("domain", "subdomain"):
        return {
            "type": "domain-name",
            "spec_version": "2.1",
            "id": f"domain-name--{_det_uuid(f'domain:{ent.normalized_value}')}",
            "value": val,
            "x_diosint_confidence": ent.confidence.to_dict(),
            "x_diosint_source": ent.source,
        }

    if etype == "ip":
        try:
            ip_obj = ipaddress.ip_address(val)
            stix_type = "ipv6-addr" if ip_obj.version == 6 else "ipv4-addr"
        except ValueError:
            stix_type = "ipv4-addr"
        return {
            "type": stix_type,
            "spec_version": "2.1",
            "id": f"{stix_type}--{_det_uuid(f'ip:{ent.normalized_value}')}",
            "value": val,
            "x_diosint_confidence": ent.confidence.to_dict(),
            "x_diosint_source": ent.source,
        }

    if etype == "email":
        return {
            "type": "email-addr",
            "spec_version": "2.1",
            "id": f"email-addr--{_det_uuid(f'email:{ent.normalized_value}')}",
            "value": val,
            "x_diosint_confidence": ent.confidence.to_dict(),
            "x_diosint_source": ent.source,
        }

    if etype in ("url", "onion_url"):
        return {
            "type": "url",
            "spec_version": "2.1",
            "id": f"url--{_det_uuid(f'url:{ent.normalized_value}')}",
            "value": val,
            "x_diosint_confidence": ent.confidence.to_dict(),
            "x_diosint_source": ent.source,
        }

    if etype in ("username", "profile", "service_account"):
        return {
            "type": "user-account",
            "spec_version": "2.1",
            "id": f"user-account--{_det_uuid(f'acct:{etype}:{ent.normalized_value}')}",
            "account_login": val,
            "account_type": ent.attributes.get("platform") or ent.attributes.get("service") or etype,
            "x_diosint_confidence": ent.confidence.to_dict(),
            "x_diosint_source": ent.source,
        }

    if etype in ("location", "coordinates"):
        obj: dict[str, Any] = {
            "type": "location",
            "spec_version": "2.1",
            "id": f"location--{_det_uuid(f'loc:{ent.normalized_value}')}",
            "created": created,
            "modified": created,
            "created_by_ref": identity_id,
            "name": ent.attributes.get("display_name") or val,
            "confidence": conf_int,
        }
        lat = ent.attributes.get("lat", ent.attributes.get("latitude"))
        lon = ent.attributes.get("lon", ent.attributes.get("longitude"))
        if lat is not None and lon is not None:
            try:
                obj["latitude"] = float(lat)
                obj["longitude"] = float(lon)
            except (TypeError, ValueError):
                pass
        return obj

    if etype == "file":
        return {
            "type": "file",
            "spec_version": "2.1",
            "id": f"file--{_det_uuid(f'file:{ent.normalized_value}')}",
            "name": val,
            "x_diosint_metadata": ent.attributes.get("metadata", {}),
            "x_diosint_confidence": ent.confidence.to_dict(),
        }

    # Genel SDO (note) fallback
    return {
        "type": "note",
        "spec_version": "2.1",
        "id": f"note--{_det_uuid(f'note:{etype}:{ent.normalized_value}')}",
        "created": created,
        "modified": created,
        "created_by_ref": identity_id,
        "abstract": f"DIOSINT {etype}: {val}",
        "content": json.dumps(ent.attributes, ensure_ascii=False, default=str),
        "confidence": conf_int,
        "object_refs": [identity_id],
    }


def build_stix_bundle(session: ScanSession) -> dict[str, Any]:
    """ScanSession verisinden STIX 2.1 standart JSON Bundle oluşturur."""
    created = _now_iso()
    identity_id = f"identity--{_det_uuid('diosint-framework-v3')}"

    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": created,
            "modified": created,
            "name": "DIOSINT Intelligence Framework",
            "identity_class": "system",
            "description": "Automated passive OSINT correlation & analysis framework.",
        }
    ]

    entity_stix_ids: dict[tuple[str, str], str] = {}
    seen_ids: set[str] = {identity_id}

    for ent in session.entities:
        stix_obj = _entity_to_stix_object(ent, identity_id, created)
        oid = stix_obj["id"]
        entity_stix_ids[ent.identity_key] = oid
        if oid not in seen_ids:
            objects.append(stix_obj)
            seen_ids.add(oid)

    # İlişki nesneleri (STIX Relationship SRO)
    for edge in session.edges:
        src_key = (edge.source_type.lower(), edge.source_value.lower())
        tgt_key = (edge.target_type.lower(), edge.target_value.lower())
        src_id = entity_stix_ids.get(src_key)
        tgt_id = entity_stix_ids.get(tgt_key)
        if not src_id or not tgt_id or src_id == tgt_id:
            continue

        rel_type = edge.edge_type.lower().replace("_", "-")
        rel_id = f"relationship--{_det_uuid(f'{src_id}:{rel_type}:{tgt_id}')}"
        if rel_id not in seen_ids:
            objects.append(
                {
                    "type": "relationship",
                    "spec_version": "2.1",
                    "id": rel_id,
                    "created": created,
                    "modified": created,
                    "created_by_ref": identity_id,
                    "relationship_type": rel_type,
                    "source_ref": src_id,
                    "target_ref": tgt_id,
                    "confidence": int(round(edge.confidence.score * 100)),
                    "description": edge.confidence.reason,
                }
            )
            seen_ids.add(rel_id)

    # Bulguları STIX Note nesnesi olarak ekle
    object_refs = list(entity_stix_ids.values())[:20] or [identity_id]
    for fnd in session.findings:
        note_id = f"note--{_det_uuid(f'finding:{session.scan_id}:{fnd.category}:{fnd.key}')}"
        if note_id not in seen_ids:
            objects.append(
                {
                    "type": "note",
                    "spec_version": "2.1",
                    "id": note_id,
                    "created": created,
                    "modified": created,
                    "created_by_ref": identity_id,
                    "abstract": f"[{fnd.severity.upper()}] {fnd.category}: {fnd.key}",
                    "content": json.dumps(
                        {"value": fnd.value, "source": fnd.source, "details": fnd.details},
                        ensure_ascii=False,
                        default=str,
                    ),
                    "confidence": int(round(fnd.confidence.score * 100)),
                    "object_refs": object_refs[:5],
                }
            )
            seen_ids.add(note_id)

    return {
        "type": "bundle",
        "id": f"bundle--{_det_uuid(session.scan_id)}",
        "spec_version": "2.1",
        "objects": objects,
    }


def export_stix(session: ScanSession, filename: str, output_dir: Path | None = None) -> Path:
    target_dir = Path(output_dir) if output_dir is not None else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    bundle = build_stix_bundle(session)
    out_path = target_dir / f"{sanitize_filename(filename, 80)}.stix.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh, ensure_ascii=False, indent=2)
    return out_path


# ─── MISP Event JSON Dışa Aktarımı ───────────────────────────────────────────

MISP_TYPE_MAP: dict[str, tuple[str, str, bool]] = {
    "domain": ("Network activity", "domain", True),
    "subdomain": ("Network activity", "hostname", True),
    "ip": ("Network activity", "ip-dst", True),
    "email": ("Payload delivery", "email-src", False),
    "url": ("Network activity", "url", False),
    "onion_url": ("Network activity", "url", True),
    "profile": ("Social network", "link", False),
    "username": ("Social network", "text", False),
    "phone": ("Person", "phone-number", False),
    "file": ("Artifacts dropped", "filename", False),
    "coordinates": ("Targeting data", "text", False),
    "location": ("Targeting data", "text", False),
}


def build_misp_event(session: ScanSession) -> dict[str, Any]:
    """ScanSession verisinden MISP uyumlu Event/Attribute JSON yapısı üretir."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    attributes: list[dict[str, Any]] = []

    for ent in session.entities:
        category, misp_type, to_ids = MISP_TYPE_MAP.get(
            ent.entity_type.lower(), ("External analysis", "text", False)
        )
        attributes.append(
            {
                "uuid": _det_uuid(f"misp-ent:{session.scan_id}:{ent.entity_type}:{ent.normalized_value}"),
                "category": category,
                "type": misp_type,
                "value": ent.value,
                "to_ids": to_ids and ent.confidence.level.value == "HIGH",
                "distribution": "0",
                "comment": (
                    f"source={ent.source} | confidence={ent.confidence.level.value} "
                    f"({ent.confidence.score}) | {ent.confidence.reason}"
                ),
            }
        )

    for fnd in session.findings:
        val_str = (
            json.dumps(fnd.value, ensure_ascii=False, default=str)
            if isinstance(fnd.value, (dict, list))
            else str(fnd.value)
        )
        attributes.append(
            {
                "uuid": _det_uuid(f"misp-fnd:{session.scan_id}:{fnd.category}:{fnd.key}"),
                "category": "External analysis",
                "type": "comment",
                "value": f"[{fnd.severity.upper()}] {fnd.category}/{fnd.key}: {val_str}",
                "to_ids": False,
                "distribution": "0",
                "comment": f"source={fnd.source} | confidence={fnd.confidence.level.value} ({fnd.confidence.score})",
            }
        )

    return {
        "Event": {
            "uuid": _det_uuid(f"misp-event:{session.scan_id}"),
            "info": f"DIOSINT [{session.module}] OSINT Analysis: {session.target}",
            "date": today,
            "threat_level_id": "4",  # Undefined / OSINT Informational
            "analysis": "2",  # Completed
            "distribution": "0",  # Your organisation only
            "published": False,
            "Orgc": {
                "name": "DIOSINT",
                "uuid": _det_uuid("diosint-orgc"),
            },
            "Tag": [
                {"name": "tlp:clear"},
                {"name": 'osint:source-type="diosint"'},
                {"name": f'diosint:module="{session.module}"'},
            ],
            "Attribute": attributes,
        }
    }


def export_misp(session: ScanSession, filename: str, output_dir: Path | None = None) -> Path:
    target_dir = Path(output_dir) if output_dir is not None else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    event = build_misp_event(session)
    out_path = target_dir / f"{sanitize_filename(filename, 80)}.misp.json"
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(event, fh, ensure_ascii=False, indent=2)
    return out_path


# ─── GraphML Dışa Aktarımı (Gephi & Neo4j Uyumlu) ───────────────────────────

def _sanitize_graphml_value(val: Any) -> str | int | float | bool:
    """GraphML XML yalnızca skaler tipleri (str/int/float/bool) destekler."""
    if isinstance(val, (bool, int, float, str)):
        return val
    if val is None:
        return ""
    return json.dumps(val, ensure_ascii=False, default=str)


def build_graph_from_session(session: ScanSession) -> nx.DiGraph:
    """ScanSession verisinden güven skoru ve ilişki tipli zengin NetworkX grafiği üretir."""
    G = nx.DiGraph()

    for ent in session.entities:
        node_id = f"{ent.entity_type}:{ent.value}"
        G.add_node(
            node_id,
            label=ent.value,
            type=ent.entity_type,
            source=ent.source,
            confidence_level=ent.confidence.level.value,
            confidence_score=float(ent.confidence.score),
            confidence_reason=ent.confidence.reason,
            attributes=_sanitize_graphml_value(ent.attributes),
        )

    for edge in session.edges:
        src_id = f"{edge.source_type}:{edge.source_value}"
        tgt_id = f"{edge.target_type}:{edge.target_value}"
        if not G.has_node(src_id):
            G.add_node(
                src_id,
                label=edge.source_value,
                type=edge.source_type,
                source=edge.source,
                confidence_level=edge.confidence.level.value,
                confidence_score=float(edge.confidence.score),
                confidence_reason=edge.confidence.reason,
            )
        if not G.has_node(tgt_id):
            G.add_node(
                tgt_id,
                label=edge.target_value,
                type=edge.target_type,
                source=edge.source,
                confidence_level=edge.confidence.level.value,
                confidence_score=float(edge.confidence.score),
                confidence_reason=edge.confidence.reason,
            )

        G.add_edge(
            src_id,
            tgt_id,
            edge_type=edge.edge_type,
            source=edge.source,
            confidence_level=edge.confidence.level.value,
            confidence_score=float(edge.confidence.score),
            confidence_reason=edge.confidence.reason,
            weight=float(edge.confidence.score),
            attributes=_sanitize_graphml_value(edge.attributes),
        )

    return G


def export_graphml(
    graph_or_session: nx.Graph | ScanSession,
    filename: str,
    output_dir: Path | None = None,
) -> Path:
    """NetworkX grafiğini veya ScanSession'ı Gephi/Neo4j uyumlu GraphML dosyasına yazar."""
    target_dir = Path(output_dir) if output_dir is not None else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    G = (
        build_graph_from_session(graph_or_session)
        if isinstance(graph_or_session, ScanSession)
        else graph_or_session
    )

    # GraphML serileştirmesi için tüm düğüm ve kenar niteliklerini skaler tiplere temizle
    clean_G = nx.DiGraph() if G.is_directed() else nx.Graph()
    for node, attrs in G.nodes(data=True):
        clean_G.add_node(
            str(node),
            **{str(k): _sanitize_graphml_value(v) for k, v in attrs.items()},
        )
    for u, v, attrs in G.edges(data=True):
        clean_G.add_edge(
            str(u),
            str(v),
            **{str(k): _sanitize_graphml_value(v_attr) for k, v_attr in attrs.items()},
        )

    out_path = target_dir / f"{sanitize_filename(filename, 80)}.graphml"
    nx.write_graphml(clean_G, out_path, encoding="utf-8")
    return out_path


def export_session(
    session: ScanSession,
    formats: list[str],
    *,
    base_name: str | None = None,
    output_dir: Path | None = None,
) -> dict[str, Path]:
    """İstenen tüm formatlarda (stix, misp, graphml) dışa aktarım yapar."""
    target_dir = Path(output_dir) if output_dir is not None else REPORTS_DIR
    name = base_name or f"{session.module}_{session.target}_{session.scan_id}"
    outputs: dict[str, Path] = {}
    for fmt in formats:
        clean_fmt = fmt.strip().lower()
        if clean_fmt == "stix":
            outputs["stix"] = export_stix(session, name, output_dir=target_dir)
        elif clean_fmt == "misp":
            outputs["misp"] = export_misp(session, name, output_dir=target_dir)
        elif clean_fmt == "graphml":
            outputs["graphml"] = export_graphml(session, name, output_dir=target_dir)
        else:
            raise ValueError(f"Desteklenmeyen dışa aktarım formatı: {fmt}")
    return outputs
