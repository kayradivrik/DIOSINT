"""
modules/network_mapper.py — Güven Skorlu OSINT Veri İlişkilendirme & Grafik Motoru
==================================================================================
- NetworkX grafiğini güven skoru (confidence_level/score/reason), kaynak (source)
  ve ilişki tipi (edge_type) metadata'sıyla zenginleştirir.
- pyvis ile etkileşimli HTML haritası, Matplotlib ile statik PNG ve
  Gephi/Neo4j uyumlu GraphML çıktısı üretir.
"""

from __future__ import annotations

from itertools import combinations
from pathlib import Path
from typing import Any

import networkx as nx

from config import REPORTS_DIR, console
from core.models import ScanSession
from utils.exporters import build_graph_from_session, export_graphml


def build_network(osint_data: list[dict[str, Any]]) -> nx.Graph:
    """
    Geriye dönük uyumlu: OSINT sözlük listesinden güven skoru ve kaynak
    metadata'lı NetworkX grafiği oluşturur.
    """
    G = nx.Graph()

    for item in osint_data:
        if not isinstance(item, dict):
            continue
        value = str(item.get("value", "")).strip()
        dtype = str(item.get("type", "unknown")).strip().lower()
        source = str(item.get("source", "unknown")).strip()
        conf = item.get("confidence") or {}
        if not value:
            continue
        G.add_node(
            value,
            label=value,
            type=dtype,
            source=source,
            confidence_level=str(conf.get("level", "MEDIUM")),
            confidence_score=float(conf.get("score", 0.60)),
            confidence_reason=str(conf.get("reason", "OSINT bulgusu")),
        )

    source_groups: dict[str, list[dict[str, Any]]] = {}
    for item in osint_data:
        if not isinstance(item, dict):
            continue
        src = str(item.get("source", "unknown")).strip()
        val = str(item.get("value", "")).strip()
        if val:
            source_groups.setdefault(src, []).append(item)

    for source, items in source_groups.items():
        for item_a, item_b in combinations(items, 2):
            a = str(item_a.get("value", "")).strip()
            b = str(item_b.get("value", "")).strip()
            if a and b and a != b and G.has_node(a) and G.has_node(b):
                conf_a = float((item_a.get("confidence") or {}).get("score", 0.60))
                conf_b = float((item_b.get("confidence") or {}).get("score", 0.60))
                edge_score = round(min(conf_a, conf_b), 3)
                edge_level = "HIGH" if edge_score >= 0.8 else "MEDIUM" if edge_score >= 0.45 else "LOW"
                G.add_edge(
                    a,
                    b,
                    edge_type=str(item_a.get("edge_type", "CO_OCCURS_IN")),
                    source=source,
                    confidence_level=edge_level,
                    confidence_score=edge_score,
                    confidence_reason=f"Aynı kaynakta ({source}) birlikte gözlendi",
                    weight=edge_score,
                )

    return G


def build_network_from_session(session: ScanSession) -> nx.DiGraph:
    """Normalize edilmiş ScanSession'dan yönlü, güven skorlu zengin NetworkX grafiği oluşturur."""
    return build_graph_from_session(session)


def export_interactive_html(G: nx.Graph, filename: str = "network_map") -> Path:
    """pyvis ile güven skoru & ilişki tipi açıklamalı etkileşimli HTML ağ haritası üretir."""
    try:
        from pyvis.network import Network
    except ImportError:
        console.print("[yellow]⚠️  pyvis kurulu değil: pip install pyvis[/]")
        return Path()

    net = Network(
        height="750px",
        width="100%",
        bgcolor="#1a1a2e",
        font_color="#e0e0e0",
        notebook=False,
        directed=G.is_directed(),
    )
    net.barnes_hut()

    COLOR_MAP = {
        "ip":              "#e94560",
        "email":           "#38bdf8",
        "username":        "#4ade80",
        "profile":         "#a855f7",
        "domain":          "#f97316",
        "subdomain":       "#fb923c",
        "phone":           "#10b981",
        "coordinates":     "#facc15",
        "location":        "#fde047",
        "file":            "#f472b6",
        "service_account": "#c084fc",
        "onion_url":       "#ef4444",
        "unknown":         "#888888",
    }

    for node, attrs in G.nodes(data=True):
        dtype = attrs.get("type", "unknown")
        label = attrs.get("label", str(node))
        conf_lvl = attrs.get("confidence_level", "MEDIUM")
        conf_scr = attrs.get("confidence_score", 0.6)
        reason = attrs.get("confidence_reason", "")
        tooltip = (
            f"Değer: {label}\n"
            f"Tür: {dtype}\n"
            f"Kaynak: {attrs.get('source', '—')}\n"
            f"Güven: {conf_lvl} ({conf_scr})\n"
            f"Gerekçe: {reason}"
        )
        net.add_node(
            str(node),
            label=str(label),
            color=COLOR_MAP.get(dtype, "#888888"),
            title=tooltip,
            size=22 if conf_lvl == "HIGH" else 18,
        )

    for u, v, attrs in G.edges(data=True):
        etype = attrs.get("edge_type", "RELATED_TO")
        conf_lvl = attrs.get("confidence_level", "MEDIUM")
        conf_scr = attrs.get("confidence_score", 0.6)
        src = attrs.get("source", "")
        title = f"{etype} | Kaynak: {src} | Güven: {conf_lvl} ({conf_scr})"
        net.add_edge(
            str(u),
            str(v),
            label=etype,
            title=title,
            width=2.5 if conf_lvl == "HIGH" else 1.5,
        )

    output_path = REPORTS_DIR / f"{filename}.html"
    net.save_graph(str(output_path))
    console.print(f"[green]✅ İnteraktif ağ haritası kaydedildi:[/] {output_path}")
    return output_path


def export_static_graph(G: nx.Graph, filename: str = "network_map") -> Path:
    """Matplotlib ile statik PNG grafiği kaydeder."""
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        console.print("[yellow]⚠️  matplotlib kurulu değil[/]")
        return Path()

    if len(G.nodes) == 0:
        console.print("[yellow]⚠️  Görselleştirilecek düğüm yok.[/]")
        return Path()

    fig, ax = plt.subplots(figsize=(14, 10), facecolor="#1a1a2e")
    ax.set_facecolor("#1a1a2e")

    pos = nx.spring_layout(G, k=2, iterations=50, seed=42)

    TYPE_COLORS = {
        "ip":          "#e94560",
        "email":       "#4fc3f7",
        "username":    "#81c784",
        "profile":     "#ba68c8",
        "domain":      "#ffb74d",
        "subdomain":   "#ff8a65",
        "phone":       "#4db6ac",
        "coordinates": "#fff176",
        "location":    "#dce775",
        "unknown":     "#90a4ae",
    }

    for dtype, color in TYPE_COLORS.items():
        nodes_of_type = [n for n, d in G.nodes(data=True) if d.get("type") == dtype]
        if nodes_of_type:
            nx.draw_networkx_nodes(
                G,
                pos,
                nodelist=nodes_of_type,
                node_color=color,
                node_size=800,
                alpha=0.9,
                ax=ax,
            )

    nx.draw_networkx_edges(G, pos, edge_color="#666688", alpha=0.65, ax=ax)
    labels = {n: d.get("label", str(n)) for n, d in G.nodes(data=True)}
    nx.draw_networkx_labels(G, pos, labels=labels, font_color="white", font_size=8, ax=ax)

    plt.title("DIOSINT Varlık İlişki Haritası", color="white", fontsize=16, pad=20)
    plt.axis("off")
    plt.tight_layout()

    output_path = REPORTS_DIR / f"{filename}.png"
    plt.savefig(output_path, dpi=150, bbox_inches="tight", facecolor="#1a1a2e")
    plt.close()

    console.print(f"[green]✅ Statik grafik kaydedildi:[/] {output_path}")
    return output_path


def export_graphml_file(G: nx.Graph, filename: str = "network_map") -> Path:
    """Gephi ve Neo4j uyumlu GraphML çıktısı kaydeder."""
    out = export_graphml(G, filename, output_dir=REPORTS_DIR)
    console.print(f"[green]✅ GraphML ağ dosyası kaydedildi:[/] {out}")
    return out


def print_graph_stats(G: nx.Graph) -> None:
    """Grafik istatistiklerini terminale yazdırır."""
    console.print("\n[bold cyan]📊 Ağ İstatistikleri[/]")
    console.print(f"  • Düğüm sayısı : [yellow]{G.number_of_nodes()}[/]")
    console.print(f"  • Kenar sayısı  : [yellow]{G.number_of_edges()}[/]")
    if G.number_of_nodes() > 0:
        undirected = G.to_undirected() if G.is_directed() else G
        components = nx.number_connected_components(undirected)
        console.print(f"  • Bileşen sayısı: [yellow]{components}[/]")
        if G.number_of_nodes() > 1:
            central = max(nx.degree_centrality(undirected).items(), key=lambda x: x[1])
            console.print(f"  • En merkezi düğüm: [green]{central[0]}[/] (skor: {central[1]:.2f})")
