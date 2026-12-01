"""
utils/output_handler.py — Premium Kurumsal Raporlama Motoru (v4.0)
==================================================================
- Executive HTML Raporu: KPI kartları, güven skoru dağılım çubukları
  (HIGH/MEDIUM/LOW), etkileşimli arama/filtreli Varlık & Bulgu tabloları,
  --diff değişiklik özeti, ilişki haritası özeti, tek tıkla JSON kopyalama
  ve Print-to-PDF (@media print) desteği.
- Ham JSON, CSV ve bağımsız --diff rapor dışa aktarımı.
- Tüm metin alanlarında tam XSS HTML kaçışı uygulanır.
"""

from __future__ import annotations

import html as html_lib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import pandas as pd

from config import REPORTS_DIR, VERSION
from utils.validators import sanitize_filename


def _esc(val: Any) -> str:
    return html_lib.escape(str(val if val is not None else "—"))


def _conf_pill(level: str, score: float) -> str:
    lvl = str(level or "MEDIUM").upper()
    pct = int(round(float(score or 0.0) * 100))
    cls = "pill-high" if lvl == "HIGH" else "pill-med" if lvl == "MEDIUM" else "pill-low"
    return f'<span class="pill {cls}">{_esc(lvl)} {pct}%</span>'


def _sev_pill(severity: str) -> str:
    sev = str(severity or "info").lower()
    cls = {
        "critical": "sev-critical",
        "high": "sev-high",
        "medium": "sev-medium",
        "warn": "sev-medium",
        "low": "sev-low",
    }.get(sev, "sev-info")
    return f'<span class="pill {cls}">{_esc(sev.upper())}</span>'


def generate_html_report(
    data: Any,
    module_name: str,
    target: str,
    timestamp_str: str,
    *,
    scan_id: Optional[str] = None,
    session: Optional[Any] = None,
    diff_report: Optional[Any] = None,
) -> str:
    """Premium kurumsal siber istihbarat yönetici raporu (Print-to-PDF uyumlu) oluşturur."""
    formatted_json = _esc(json.dumps(data, indent=2, ensure_ascii=False, default=str))
    safe_target = _esc(target)
    safe_module = _esc(module_name)
    safe_ts = _esc(timestamp_str)
    safe_scan_id = _esc(scan_id or getattr(session, "scan_id", "—"))

    entities = getattr(session, "entities", []) if session is not None else []
    findings = getattr(session, "findings", []) if session is not None else []
    edges = getattr(session, "edges", []) if session is not None else []

    # Güven dağılımı hesapla
    high_cnt = sum(1 for e in entities if e.confidence.level.value == "HIGH") + sum(
        1 for f in findings if f.confidence.level.value == "HIGH"
    )
    med_cnt = sum(1 for e in entities if e.confidence.level.value == "MEDIUM") + sum(
        1 for f in findings if f.confidence.level.value == "MEDIUM"
    )
    low_cnt = sum(1 for e in entities if e.confidence.level.value == "LOW") + sum(
        1 for f in findings if f.confidence.level.value == "LOW"
    )
    total_scored = max(1, high_cnt + med_cnt + low_cnt)
    high_pct = round((high_cnt / total_scored) * 100, 1)
    med_pct = round((med_cnt / total_scored) * 100, 1)
    low_pct = round((low_cnt / total_scored) * 100, 1)

    alert_cnt = sum(1 for f in findings if str(f.severity).lower() in ("critical", "high"))

    # Varlık tablosu satırları
    entity_rows_html = ""
    if entities:
        rows = []
        for ent in entities:
            attrs_preview = ", ".join(
                f"{k}={v}" for k, v in list((ent.attributes or {}).items())[:4] if v not in (None, "", [], {})
            )[:140]
            rows.append(
                f'<tr data-search="{_esc((ent.entity_type + " " + ent.value + " " + ent.source).lower())}">'
                f'<td><span class="type-tag">{_esc(ent.entity_type.upper())}</span></td>'
                f'<td class="mono">{_esc(ent.value)}</td>'
                f"<td>{_esc(ent.source)}</td>"
                f"<td>{_conf_pill(ent.confidence.level.value, ent.confidence.score)}</td>"
                f'<td class="muted">{_esc(attrs_preview or ent.confidence.reason)}</td>'
                "</tr>"
            )
        entity_rows_html = "\n".join(rows)

    # Bulgu tablosu satırları
    finding_rows_html = ""
    if findings:
        rows = []
        for fnd in findings:
            val_str = (
                json.dumps(fnd.value, ensure_ascii=False, default=str)
                if isinstance(fnd.value, (dict, list))
                else str(fnd.value)
            )[:180]
            rows.append(
                f'<tr data-search="{_esc((fnd.category + " " + fnd.key + " " + val_str + " " + fnd.severity).lower())}">'
                f"<td>{_sev_pill(fnd.severity)}</td>"
                f'<td><span class="type-tag">{_esc(fnd.category)}</span></td>'
                f'<td class="mono">{_esc(fnd.key)}</td>'
                f"<td>{_esc(val_str)}</td>"
                f"<td>{_conf_pill(fnd.confidence.level.value, fnd.confidence.score)}</td>"
                "</tr>"
            )
        finding_rows_html = "\n".join(rows)

    # İlişki kenarı satırları
    edge_rows_html = ""
    if edges:
        rows = []
        for edge in edges[:60]:
            rows.append(
                "<tr>"
                f'<td class="mono">{_esc(edge.source_value)}</td>'
                f'<td><span class="edge-tag">{_esc(edge.edge_type)}</span></td>'
                f'<td class="mono">{_esc(edge.target_value)}</td>'
                f"<td>{_conf_pill(edge.confidence.level.value, edge.confidence.score)}</td>"
                f'<td class="muted">{_esc(edge.source)}</td>'
                "</tr>"
            )
        edge_rows_html = "\n".join(rows)

    # --diff bölümü
    diff_section_html = ""
    if diff_report is not None:
        diff_dict = diff_report.to_dict() if hasattr(diff_report, "to_dict") else dict(diff_report)
        diff_rows = []
        for item in diff_dict.get("added", []):
            diff_rows.append(
                f'<tr><td><span class="pill pill-high">+ EKLENDİ</span></td>'
                f'<td>{_esc(item.get("kind"))}:{_esc(item.get("type"))}</td>'
                f'<td class="mono">{_esc(item.get("value"))}</td></tr>'
            )
        for item in diff_dict.get("removed", []):
            diff_rows.append(
                f'<tr><td><span class="pill sev-critical">- EKSİLDİ</span></td>'
                f'<td>{_esc(item.get("kind"))}:{_esc(item.get("type"))}</td>'
                f'<td class="mono">{_esc(item.get("value"))}</td></tr>'
            )
        for item in diff_dict.get("changed", []):
            chg = "; ".join(
                f"{k}: {v.get('old')} -> {v.get('new')}" for k, v in (item.get("changes") or {}).items()
            )
            diff_rows.append(
                f'<tr><td><span class="pill pill-med">~ DEĞİŞTİ</span></td>'
                f'<td>{_esc(item.get("kind"))}:{_esc(item.get("type"))}</td>'
                f'<td class="mono">{_esc(item.get("key"))} ({_esc(chg)})</td></tr>'
            )
        diff_body = "\n".join(diff_rows) or '<tr><td colspan="3" class="muted">Önceki taramaya göre değişiklik yok.</td></tr>'
        diff_section_html = f"""
        <section class="section">
            <div class="section-head">
                <h2>Değişiklik Takibi (--diff)</h2>
                <span class="muted">Baz: {_esc(diff_dict.get("baseline_scan_id"))}</span>
            </div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Durum</th><th>Tür</th><th>Detay</th></tr></thead>
                    <tbody>{diff_body}</tbody>
                </table>
            </div>
        </section>
        """

    entities_section = (
        f"""
        <section class="section">
            <div class="section-head">
                <h2>Çıkarılan Varlıklar ({len(entities)})</h2>
                <input id="entityFilter" class="search-box" type="search" placeholder="Varlık, IP, domain veya kaynak ara..." oninput="filterTable('entityFilter','entityTable')" />
            </div>
            <div class="table-wrap">
                <table id="entityTable">
                    <thead><tr><th>Tip</th><th>Değer</th><th>Kaynak</th><th>Güven</th><th>Bağlam / Gerekçe</th></tr></thead>
                    <tbody>{entity_rows_html}</tbody>
                </table>
            </div>
        </section>
        """
        if entities
        else ""
    )

    findings_section = (
        f"""
        <section class="section">
            <div class="section-head">
                <h2>İstihbarat &amp; Güvenlik Bulguları ({len(findings)})</h2>
                <input id="findingFilter" class="search-box" type="search" placeholder="Bulgu, seviye veya kategori ara..." oninput="filterTable('findingFilter','findingTable')" />
            </div>
            <div class="table-wrap">
                <table id="findingTable">
                    <thead><tr><th>Seviye</th><th>Kategori</th><th>Anahtar</th><th>Değer</th><th>Güven</th></tr></thead>
                    <tbody>{finding_rows_html}</tbody>
                </table>
            </div>
        </section>
        """
        if findings
        else ""
    )

    edges_section = (
        f"""
        <section class="section">
            <div class="section-head">
                <h2>Varlık İlişki Özeti ({len(edges)} kenar)</h2>
            </div>
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Kaynak Varlık</th><th>İlişki</th><th>Hedef Varlık</th><th>Güven</th><th>Modül</th></tr></thead>
                    <tbody>{edge_rows_html}</tbody>
                </table>
            </div>
        </section>
        """
        if edges
        else ""
    )

    # Kanıt İzi (Evidence Ledger) bölümü
    ledger_items = session.evidence_ledger() if (session is not None and hasattr(session, "evidence_ledger")) else []
    evidence_section = ""
    if ledger_items:
        ev_rows = []
        for ev in ledger_items[:120]:
            raw_preview = json.dumps(ev.get("raw_data"), ensure_ascii=False, default=str)[:220]
            ev_rows.append(
                f'<tr data-search="{_esc((str(ev.get("subject")) + " " + str(ev.get("source")) + " " + str(ev.get("method")) + " " + raw_preview).lower())}">'
                f'<td><span class="type-tag">{_esc(str(ev.get("subject_kind", "")).upper())}</span></td>'
                f'<td class="mono">{_esc(ev.get("subject"))}</td>'
                f'<td>{_esc(ev.get("source"))}<div class="muted">{_esc(ev.get("method"))}</div></td>'
                f'<td class="mono muted">{_esc(str(ev.get("collected_at", ""))[:19])}</td>'
                f'<td class="mono">{_esc(raw_preview)}<div class="muted">{_esc(ev.get("confidence_reason"))}</div></td>'
                "</tr>"
            )
        evidence_section = f"""
        <section class="section">
            <div class="section-head">
                <h2>Kanıt İzi / Evidence Ledger ({len(ledger_items)} kayıt)</h2>
                <input id="evFilter" class="search-box" type="search" placeholder="Kanıt, kaynak, DNS veya yöntem ara..." oninput="filterTable('evFilter','evTable')" />
            </div>
            <div class="table-wrap">
                <table id="evTable">
                    <thead><tr><th>Tür</th><th>Konu</th><th>Kaynak &amp; Yöntem</th><th>Zaman (UTC)</th><th>Ham Kanıt &amp; Güven Gerekçesi</th></tr></thead>
                    <tbody>{"".join(ev_rows)}</tbody>
                </table>
            </div>
        </section>
        """

    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>DIOSINT v{VERSION} Yönetici Raporu — {safe_target}</title>
    <style>
        :root {{
            --bg: #07070c;
            --surface: #0f1018;
            --surface-2: #161824;
            --border: #26293b;
            --primary: #d946ef;
            --cyan: #38bdf8;
            --green: #10b981;
            --yellow: #f59e0b;
            --red: #ef4444;
            --text: #f8fafc;
            --muted: #94a3b8;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background: radial-gradient(circle at top right, rgba(217,70,239,0.10), transparent 40%),
                        radial-gradient(circle at top left, rgba(56,189,248,0.08), transparent 35%),
                        var(--bg);
            color: var(--text);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
            padding: 32px 18px;
            line-height: 1.55;
        }}
        .container {{
            max-width: 1180px;
            margin: 0 auto;
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 18px;
            padding: 36px;
            box-shadow: 0 24px 60px rgba(0,0,0,0.55);
        }}
        .header {{
            display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px;
            border-bottom: 1px solid var(--border); padding-bottom: 22px; margin-bottom: 26px;
        }}
        .brand {{ display: flex; align-items: center; gap: 14px; }}
        .logo {{
            width: 46px; height: 46px; border-radius: 12px;
            background: linear-gradient(135deg, var(--primary), var(--cyan));
            display: flex; align-items: center; justify-content: center;
            font-weight: 800; font-size: 18px; color: #fff; letter-spacing: 0.04em;
        }}
        .brand h1 {{ font-size: 21px; font-weight: 800; letter-spacing: -0.02em; }}
        .brand p {{ font-size: 13px; color: var(--muted); }}
        .header-actions {{ display: flex; align-items: center; gap: 10px; }}
        .badge {{
            padding: 6px 14px; border-radius: 999px; font-size: 12px; font-weight: 700;
            background: rgba(217,70,239,0.14); border: 1px solid var(--primary); color: var(--primary);
            text-transform: uppercase;
        }}
        .btn {{
            padding: 7px 14px; border-radius: 9px; font-size: 12px; font-weight: 600; cursor: pointer;
            background: var(--surface-2); border: 1px solid var(--border); color: var(--text);
        }}
        .btn:hover {{ border-color: var(--cyan); color: var(--cyan); }}
        .kpi-grid {{
            display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 14px; margin-bottom: 24px;
        }}
        .kpi {{
            background: var(--surface-2); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
        }}
        .kpi-label {{ font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; font-weight: 600; }}
        .kpi-val {{ font-size: 22px; font-weight: 800; margin-top: 6px; color: var(--cyan); word-break: break-word; }}
        .kpi-val.sm {{ font-size: 14px; color: var(--text); }}
        .kpi-val.alert {{ color: var(--red); }}
        .conf-bar-card {{
            background: var(--surface-2); border: 1px solid var(--border); border-radius: 12px;
            padding: 16px 20px; margin-bottom: 28px;
        }}
        .conf-bar {{
            height: 12px; border-radius: 999px; overflow: hidden; display: flex;
            background: #1f2333; margin: 10px 0 8px;
        }}
        .bar-high {{ background: var(--green); }}
        .bar-med {{ background: var(--yellow); }}
        .bar-low {{ background: var(--red); }}
        .conf-legend {{ display: flex; gap: 18px; flex-wrap: wrap; font-size: 12px; color: var(--muted); }}
        .section {{ margin-top: 28px; }}
        .section-head {{
            display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 12px;
        }}
        .section-head h2 {{ font-size: 16px; font-weight: 700; color: var(--text); }}
        .search-box {{
            background: var(--surface-2); border: 1px solid var(--border); border-radius: 9px;
            color: var(--text); padding: 7px 12px; font-size: 13px; min-width: 260px; outline: none;
        }}
        .search-box:focus {{ border-color: var(--primary); }}
        .table-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
        th {{
            text-align: left; padding: 11px 14px; background: var(--surface-2);
            color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em;
            border-bottom: 1px solid var(--border);
        }}
        td {{ padding: 10px 14px; border-bottom: 1px solid rgba(38,41,59,0.65); vertical-align: top; }}
        tr:last-child td {{ border-bottom: none; }}
        .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; word-break: break-all; }}
        .muted {{ color: var(--muted); font-size: 12px; }}
        .type-tag {{
            display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700;
            background: rgba(56,189,248,0.14); color: var(--cyan);
        }}
        .edge-tag {{
            display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 11px; font-weight: 700;
            background: rgba(217,70,239,0.14); color: var(--primary);
        }}
        .pill {{
            display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap;
        }}
        .pill-high {{ background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }}
        .pill-med {{ background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35); }}
        .pill-low {{ background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.35); }}
        .sev-critical {{ background: rgba(239,68,68,0.22); color: #fca5a5; border: 1px solid var(--red); }}
        .sev-high {{ background: rgba(249,115,22,0.20); color: #fdba74; border: 1px solid #f97316; }}
        .sev-medium {{ background: rgba(245,158,11,0.18); color: #fcd34d; }}
        .sev-low {{ background: rgba(56,189,248,0.16); color: #7dd3fc; }}
        .sev-info {{ background: rgba(148,163,184,0.14); color: #cbd5e1; }}
        details {{ margin-top: 26px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 12px; padding: 14px 18px; }}
        summary {{ cursor: pointer; font-weight: 700; font-size: 14px; color: var(--cyan); }}
        pre {{
            margin-top: 14px; background: #05070e; border: 1px solid var(--border); border-radius: 10px;
            padding: 16px; overflow-x: auto; font-family: ui-monospace, Consolas, monospace;
            font-size: 12px; color: #7dd3fc; max-height: 480px;
        }}
        .footer {{
            margin-top: 34px; padding-top: 18px; border-top: 1px solid var(--border);
            display: flex; justify-content: space-between; flex-wrap: wrap; gap: 10px;
            font-size: 12px; color: var(--muted);
        }}
        @media print {{
            body {{ background: #fff; color: #111; padding: 0; }}
            .container {{ box-shadow: none; border: none; padding: 12px; background: #fff; }}
            .kpi, .conf-bar-card, th, details {{ background: #f8fafc !important; color: #111 !important; border-color: #cbd5e1 !important; }}
            .kpi-val, td, h1, h2 {{ color: #111 !important; }}
            .no-print, .search-box {{ display: none !important; }}
            pre {{ max-height: none; color: #111; background: #f1f5f9; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div class="brand">
                <div class="logo">DI</div>
                <div>
                    <h1>DIOSINT — YÖNETİCİ İSTİHBARAT RAPORU</h1>
                    <p>Enterprise OSINT Correlation &amp; Analysis Framework v{VERSION}</p>
                </div>
            </div>
            <div class="header-actions">
                <span class="badge">{safe_module}</span>
                <button class="btn no-print" onclick="window.print()">PDF / Yazdır</button>
                <button class="btn no-print" onclick="copyRawJson()">JSON Kopyala</button>
            </div>
        </header>

        <div class="kpi-grid">
            <div class="kpi"><div class="kpi-label">Hedef</div><div class="kpi-val sm">{safe_target}</div></div>
            <div class="kpi"><div class="kpi-label">Tarama Kimliği</div><div class="kpi-val sm">{safe_scan_id}</div></div>
            <div class="kpi"><div class="kpi-label">Varlık / Bulgu / Kenar</div><div class="kpi-val">{len(entities)} / {len(findings)} / {len(edges)}</div></div>
            <div class="kpi"><div class="kpi-label">Kritik / Yüksek Uyarı</div><div class="kpi-val {'alert' if alert_cnt else ''}">{alert_cnt}</div></div>
            <div class="kpi"><div class="kpi-label">Tarama Zamanı</div><div class="kpi-val sm">{safe_ts}</div></div>
        </div>

        <div class="conf-bar-card">
            <div class="kpi-label">Güven Skoru Dağılımı (Confidence Score Distribution)</div>
            <div class="conf-bar">
                <div class="bar-high" style="width:{high_pct}%"></div>
                <div class="bar-med" style="width:{med_pct}%"></div>
                <div class="bar-low" style="width:{low_pct}%"></div>
            </div>
            <div class="conf-legend">
                <span><strong style="color:#34d399">HIGH:</strong> {high_cnt} ({high_pct}%)</span>
                <span><strong style="color:#fbbf24">MEDIUM:</strong> {med_cnt} ({med_pct}%)</span>
                <span><strong style="color:#f87171">LOW:</strong> {low_cnt} ({low_pct}%)</span>
            </div>
        </div>

        {diff_section_html}
        {entities_section}
        {findings_section}
        {edges_section}
        {evidence_section}

        <details {'open' if not (entities or findings) else ''}>
            <summary>Ham İstihbarat Verisi (JSON)</summary>
            <pre><code id="rawJsonBlock">{formatted_json}</code></pre>
        </details>

        <footer class="footer">
            <span>TLP:CLEAR • Yalnızca Yasal Güvenlik Testleri ve İzinli Araştırmalar İçindir</span>
            <span>DIOSINT Intelligence Engine v{VERSION}</span>
        </footer>
    </div>

    <script>
        function filterTable(inputId, tableId) {{
            const q = (document.getElementById(inputId).value || '').toLowerCase();
            const rows = document.querySelectorAll('#' + tableId + ' tbody tr');
            rows.forEach(r => {{
                const hay = r.getAttribute('data-search') || r.innerText.toLowerCase();
                r.style.display = hay.includes(q) ? '' : 'none';
            }});
        }}
        function copyRawJson() {{
            const txt = document.getElementById('rawJsonBlock').innerText;
            if (navigator.clipboard) navigator.clipboard.writeText(txt);
        }}
    </script>
</body>
</html>"""


def save_report(
    data: list[dict[str, Any]] | dict[str, Any],
    module_name: str,
    target: str,
    fmt: str = "both",
    *,
    scan_id: Optional[str] = None,
    session: Optional[Any] = None,
    diff_report: Optional[Any] = None,
    output_dir: Optional[Path] = None,
) -> Path:
    """Sonuçları reports/ klasörüne JSON, CSV ve Premium Executive HTML olarak kaydeder."""
    target_dir = Path(output_dir) if output_dir is not None else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now()
    timestamp = now.strftime("%Y%m%d_%H%M%S")
    timestamp_human = now.strftime("%d.%m.%Y %H:%M:%S")
    safe_target = sanitize_filename(target, max_len=50)
    safe_mod = sanitize_filename(module_name, max_len=30)
    base_name = f"{safe_mod}_{safe_target}_{timestamp}"

    # 1. JSON
    json_path = target_dir / f"{base_name}.json"
    report = {
        "version": VERSION,
        "scan_id": scan_id or (session.scan_id if session is not None else None),
        "module": module_name,
        "target": target,
        "timestamp": now.isoformat(),
        "results": data,
    }
    if diff_report is not None:
        report["diff"] = diff_report.to_dict() if hasattr(diff_report, "to_dict") else diff_report
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2, default=str)

    # 2. Premium Executive HTML Raporu
    html_path = target_dir / f"{base_name}.html"
    html_content = generate_html_report(
        data,
        module_name,
        target,
        timestamp_human,
        scan_id=scan_id,
        session=session,
        diff_report=diff_report,
    )
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    # 3. CSV
    if fmt in ("csv", "both"):
        csv_path = target_dir / f"{base_name}.csv"
        rows = data if isinstance(data, list) else [data]
        try:
            pd.DataFrame(rows).to_csv(csv_path, index=False, encoding="utf-8-sig")
        except Exception:
            pass

    return html_path


def save_diff_report(
    diff_report: Any,
    *,
    output_dir: Optional[Path] = None,
    filename: Optional[str] = None,
) -> dict[str, Path]:
    """Bağımsız --diff-out JSON ve HTML değişiklik raporu üretir."""
    target_dir = Path(output_dir) if output_dir is not None else REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    diff_dict = diff_report.to_dict() if hasattr(diff_report, "to_dict") else dict(diff_report)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = sanitize_filename(
        filename or f"diff_{diff_dict.get('module', 'scan')}_{diff_dict.get('target', 'target')}_{ts}",
        max_len=80,
    )

    json_path = target_dir / f"{base}.json"
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(diff_dict, fh, ensure_ascii=False, indent=2, default=str)

    html_path = target_dir / f"{base}.html"
    html_content = generate_html_report(
        diff_dict,
        module_name=f"diff:{diff_dict.get('module', '')}",
        target=str(diff_dict.get("target", "")),
        timestamp_str=datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
        scan_id=diff_dict.get("current_scan_id"),
        diff_report=diff_dict,
    )
    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(html_content)

    return {"json": json_path, "html": html_path}


def load_report(path: Path | str) -> dict[str, Any]:
    """Daha önce kaydedilmiş bir JSON rapor dosyasını yükler."""
    p = Path(path)
    with open(p, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return data if isinstance(data, dict) else {"results": data}
