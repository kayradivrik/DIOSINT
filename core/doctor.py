"""
core/doctor.py — Sistem Sağlık & Teşhis Denetimi (diosint doctor)
=================================================================
Python sürümü, bağımlılıklar, SQLite/Cache DB sağlığı, YAML kuralları,
dinamik eklentiler, opsiyonel API anahtarları, webhook'lar ve Tor soket
durumunu tek bir teşhis raporunda kontrol eder.
"""

from __future__ import annotations

import importlib
import socket
import sys
from typing import Any
from urllib.parse import urlparse

from rich.panel import Panel
from rich.table import Table

from config import (
    DB_PATH,
    GITHUB_TOKEN,
    HIBP_API_KEY,
    LOGS_DIR,
    OTX_API_KEY,
    SHODAN_API_KEY,
    TOR_SOCKS_PROXY,
    USE_TOR,
    VERSION,
    VIRUSTOTAL_API_KEY,
    WEBHOOK_DISCORD_URL,
    WEBHOOK_SLACK_URL,
    WEBHOOK_TELEGRAM_TOKEN,
    console,
)
from core.database import db
from core.plugin_manager import plugin_manager
from utils.cache_manager import response_cache
from utils.proxy_manager import proxy_manager

REQUIRED_PACKAGES = [
    ("httpx", "Async HTTP İstemcisi"),
    ("rich", "Terminal UI"),
    ("typer", "CLI Çerçevesi"),
    ("bs4", "HTML Ayrıştırıcı"),
    ("lxml", "Hızlı XML/HTML Motoru"),
    ("networkx", "Varlık Grafiği Motoru"),
    ("pyvis", "Etkileşimli HTML Grafiği"),
    ("PIL", "EXIF & Görüntü Forensics"),
    ("pypdf", "PDF Forensics"),
    ("yaml", "YAML Kural Yükleyici"),
    ("fastapi", "DIOSINT Studio Web API"),
    ("uvicorn", "DIOSINT Studio ASGI Sunucusu"),
]


def _check_tor_socket() -> tuple[bool, str]:
    if not USE_TOR:
        return True, "Devre dışı (USE_TOR=false)"
    parsed = urlparse(TOR_SOCKS_PROXY)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 9050
    try:
        with socket.create_connection((host, port), timeout=2.0):
            return True, f"Aktif ({host}:{port} erişilebilir)"
    except Exception as exc:
        return False, f"Erişilemiyor ({host}:{port}): {exc}"


def run_doctor() -> dict[str, Any]:
    """Tüm alt sistemleri denetler ve yapılandırılmış sağlık raporu döndürür."""
    deps: list[dict[str, Any]] = []
    for mod_name, purpose in REQUIRED_PACKAGES:
        try:
            importlib.import_module(mod_name)
            deps.append({"package": mod_name, "purpose": purpose, "ok": True})
        except ImportError:
            deps.append({"package": mod_name, "purpose": purpose, "ok": False})

    # Veritabanı ve önbellek sağlığı
    db_ok = True
    scan_count = 0
    try:
        scan_count = len(db.list_scans(limit=1000))
    except Exception:
        db_ok = False

    cache_stats = response_cache.stats()
    plugin_summary = plugin_manager.summary()
    tor_ok, tor_msg = _check_tor_socket()

    api_keys = {
        "SHODAN_API_KEY": bool(SHODAN_API_KEY and "YOUR_" not in SHODAN_API_KEY),
        "VIRUSTOTAL_API_KEY": bool(VIRUSTOTAL_API_KEY and "YOUR_" not in VIRUSTOTAL_API_KEY),
        "HIBP_API_KEY": bool(HIBP_API_KEY and "YOUR_" not in HIBP_API_KEY),
        "GITHUB_TOKEN": bool(GITHUB_TOKEN),
        "OTX_API_KEY": bool(OTX_API_KEY),
        "DISCORD_WEBHOOK": bool(WEBHOOK_DISCORD_URL),
        "SLACK_WEBHOOK": bool(WEBHOOK_SLACK_URL),
        "TELEGRAM_BOT": bool(WEBHOOK_TELEGRAM_TOKEN),
    }

    overall_ok = all(d["ok"] for d in deps) and db_ok and tor_ok
    return {
        "version": VERSION,
        "python": sys.version.split()[0],
        "overall_ok": overall_ok,
        "dependencies": deps,
        "database": {"ok": db_ok, "path": str(DB_PATH), "saved_scans": scan_count},
        "cache": cache_stats,
        "rules_and_plugins": plugin_summary,
        "network": {"proxy_status": proxy_manager.status(), "tor_ok": tor_ok, "tor_details": tor_msg},
        "logs_dir": str(LOGS_DIR),
        "api_keys": api_keys,
    }


def display_doctor_report(report: dict[str, Any]) -> None:
    status_banner = (
        "[bold green]SİSTEM SAĞLIKLI[/bold green]"
        if report["overall_ok"]
        else "[bold yellow]EKSİK VEYA UYARI VAR[/bold yellow]"
    )
    console.print(
        Panel(
            f"[bold cyan]DIOSINT Sürümü:[/] v{report['version']}  |  "
            f"[bold cyan]Python:[/] {report['python']}  |  [bold]Durum:[/] {status_banner}\n"
            f"[bold cyan]SQLite DB:[/] {report['database']['path']} ({report['database']['saved_scans']} kayıtlı tarama)\n"
            f"[bold cyan]TTL Önbellek:[/] {report['cache']['active_entries']} aktif kayıt ({report['cache']['size_kb']} KB)\n"
            f"[bold cyan]YAML & Eklentiler:[/] {report['rules_and_plugins']['platforms_count']} platform, "
            f"{report['rules_and_plugins']['tech_signatures_count']} web imzası, "
            f"{len(report['rules_and_plugins']['plugins'])} dinamik eklenti\n"
            f"[bold cyan]Ağ / Proxy:[/] {report['network']['proxy_status']} | Tor: {report['network']['tor_details']}",
            title="DIOSINT Doctor — Sistem Teşhis Özeti",
            border_style="#d946ef",
        )
    )

    dep_table = Table(title="Bağımlılık Kontrolü", border_style="cyan")
    dep_table.add_column("Modül", style="bold white")
    dep_table.add_column("Görev", style="dim")
    dep_table.add_column("Durum", width=12)
    for d in report["dependencies"]:
        dep_table.add_row(d["package"], d["purpose"], "[bold green]OK[/bold green]" if d["ok"] else "[bold red]EKSİK[/bold red]")
    console.print(dep_table)

    key_table = Table(title="Opsiyonel API Anahtarları & Webhook Durumu", border_style="magenta")
    key_table.add_column("Değişken (.env)", style="bold cyan")
    key_table.add_column("Durum", width=18)
    for k, configured in report["api_keys"].items():
        key_table.add_row(k, "[bold green]Tanımlı[/bold green]" if configured else "[dim]Tanımsız (Opsiyonel)[/dim]")
    console.print(key_table)
    console.print()
