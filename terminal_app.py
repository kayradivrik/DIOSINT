"""
terminal_app.py — DIOSINT v4.0 Cyber / CMD Hacker Edition
=========================================================
Neon pembe/mor ASCII banner ve 3 sütunlu numaralı interaktif menü konsolu.
Tüm [1]-[20] seçeneklerini korur ve v4.0 yeteneklerini entegre eder:
- [5] Gerçek Full Target Recon (hedef tipini otomatik algılar, tüm modülleri çalıştırır)
- [21] RDAP / WHOIS Analizi
- [22] Toplu Hedef Taraması (--targets-file)
- [23] DIOSINT Studio Web Dashboard (http://127.0.0.1:8080)
- [24] Sistem Sağlık Teşhisi (Doctor)
"""

from __future__ import annotations

import asyncio
import io
import os
import sys
from pathlib import Path
from typing import Any

if sys.platform == "win32" and "pytest" not in sys.modules:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

console = Console()

from config import PIVOT_MAX_DEPTH, REPORTS_DIR, STUDIO_HOST, STUDIO_PORT, VERSION
from core.batch_engine import display_batch_summary, load_targets_file, run_batch_scan, run_full_target_recon
from core.case_wizard import collect_case_seeds_interactive, display_case_dossier, run_cyber_case
from core.database import db
from core.demo_engine import run_offline_demo
from core.diff_engine import compare_scans, display_diff_report
from core.doctor import display_doctor_report, run_doctor
from core.normalizer import build_scan_session
from core.pivot_engine import display_pivot_summary, run_pivot_pipeline
from core.plugin_manager import plugin_manager
from modules.darkweb import search_darkweb
from modules.email_osint import analyze_email
from modules.geoint import lookup_coords
from modules.ip_lookup import lookup_ip
from modules.metadata_extractor import extract_metadata
from modules.phone_lookup import analyze_phone
from modules.rdap_lookup import lookup_rdap
from modules.scraper import scrape_target
from modules.subdomain_recon import discover_subdomains
from modules.username_lookup import display_results as display_username_results
from modules.username_lookup import lookup_username, to_dict_list as username_to_dict
from utils.cache_manager import response_cache
from utils.exporters import export_session
from utils.http_client import configure_http_client, http_client
from utils.i18n import get_language, load_saved_language, set_language, t
from utils.logger import logger
from utils.opsec import AnonymousModeError, opsec
from utils.output_handler import save_report


def clear_screen() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def render_banner() -> None:
    banner_text = """
 [bold #d946ef]██████╗ ██╗ ██████╗ ███████╗██╗███╗   ██╗████████╗[/]
 [bold #c026d3]██╔══██╗██║██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝[/]
 [bold #a855f7]██║  ██║██║██║   ██║███████╗██║██╔██╗ ██║   ██║   [/]
 [bold #9333ea]██║  ██║██║██║   ██║╚════██║██║██║╚██╗██║   ██║   [/]
 [bold #7e22ce]██████╔╝██║╚██████╔╝███████║██║██║ ╚████║   ██║   [/]
 [bold #6b21a8]╚═════╝ ╚═╝ ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝   [/]"""
    console.print(banner_text)
    console.print(
        Align.center(f"[bold #ec4899]github.com/kayradivrik/DIOSINT  |  v{VERSION} Enterprise OSINT & Studio Edition[/bold #ec4899]")
    )
    console.print(Align.center(f"[dim red]{t('disclaimer_1')}[/dim red]"))
    console.print(Align.center(f"[dim red]{t('disclaimer_2')}[/dim red]\n"))


def choose_startup_language() -> None:
    """Açılışta Türkçe / English dil seçim ekranını gösterir."""
    clear_screen()
    render_banner()
    console.print(
        Panel(
            "[bold cyan][1][/bold cyan] Türkçe\n[bold cyan][2][/bold cyan] English",
            title="Dil Seçimi / Language Selection",
            border_style="#d946ef",
            padding=(1, 4),
        )
    )
    saved = load_saved_language()
    default_opt = "2" if saved == "en" else "1"
    try:
        pick = Prompt.ask("[bold white]Seçim / Select (1-2)[/bold white]", choices=["1", "2"], default=default_opt)
    except (KeyboardInterrupt, EOFError):
        pick = default_opt
    set_language("en" if pick == "2" else "tr", persist=True)


def render_menu() -> None:
    menu_content = Text()

    def _row(a_num: str, a_key: str, a_style: str, b_num: str, b_key: str, b_style: str, c_num: str, c_key: str, c_style: str) -> None:
        menu_content.append(f" [{a_num}] ", style=f"bold {a_style}")
        menu_content.append(f"{t(a_key):<27}", style="white" if a_style == "#d946ef" else f"bold {a_style}")
        menu_content.append(f" [{b_num}] ", style=f"bold {b_style}")
        menu_content.append(f"{t(b_key):<27}", style="white" if b_style == "#d946ef" else f"bold {b_style}")
        menu_content.append(f" [{c_num}] ", style=f"bold {c_style}")
        menu_content.append(f"{t(c_key)}\n", style="white" if c_style == "#d946ef" else f"bold {c_style}")

    _row("1", "menu_1", "#d946ef", "6", "menu_6", "#d946ef", "11", "menu_11", "#d946ef")
    _row("2", "menu_2", "#d946ef", "7", "menu_7", "#d946ef", "12", "menu_12", "#d946ef")
    _row("3", "menu_3", "#d946ef", "8", "menu_8", "#d946ef", "13", "menu_13", "#d946ef")
    _row("4", "menu_4", "#d946ef", "9", "menu_9", "#d946ef", "14", "menu_14", "#d946ef")
    _row("5", "menu_5", "#10b981", "10", "menu_10", "#d946ef", "15", "menu_15", "#d946ef")
    _row("16", "menu_16", "#d946ef", "17", "menu_17", "#38bdf8", "18", "menu_18", "#38bdf8")
    _row("19", "menu_19", "#38bdf8", "20", "menu_20", "#38bdf8", "21", "menu_21", "#38bdf8")
    _row("22", "menu_22", "#10b981", "23", "menu_23", "#f59e0b", "24", "menu_24", "#10b981")
    _row("25", "menu_25", "#ef4444", "26", "menu_26", "#22d3ee", "27", "menu_27", "#eab308")
    _row("28", "menu_28", "#a855f7", "29", "menu_29", "#94a3b8", "00", "menu_00", "#ef4444")

    cache_label = "CACHE:ON" if response_cache.enabled else "CACHE:OFF"
    anon_label = "ANON:ON(TOR)" if opsec.anonymous_mode else "ANON:OFF"
    lang_label = get_language().upper()
    panel = Panel(
        menu_content,
        border_style="bold #eab308" if opsec.anonymous_mode else "bold #d946ef",
        padding=(1, 2),
        subtitle=f"[bold #ec4899]DIOSINT v{VERSION} | {lang_label} | {anon_label} | {cache_label}[/bold #ec4899]",
        subtitle_align="right",
    )
    console.print(panel)


def _persist_and_diff(module_name: str, target: str, raw_data: Any, *, session: Any = None) -> str:
    """Sonucu SQLite veritabanına kaydeder; önceki tarama varsa --diff gösterir ve Executive HTML üretir."""
    active_session = session if session is not None else build_scan_session(module_name, target, raw_data)
    previous = db.get_latest_scan(target, module=active_session.module)
    db.save_scan(active_session)
    console.print(f"[dim]SQLite tarama kaydı:[/] [bold cyan]{active_session.scan_id}[/]")

    diff_rep = None
    if previous is not None:
        diff_rep = compare_scans(previous, active_session)
        if diff_rep.has_changes:
            console.print("[bold yellow][!] Önceki taramaya göre değişiklikler tespit edildi![/bold yellow]")
            display_diff_report(diff_rep)
        else:
            console.print("[dim][=] Önceki taramayla aynı sonuçlar (değişiklik yok).[/dim]")

    report_file = save_report(
        raw_data,
        active_session.module,
        target,
        scan_id=active_session.scan_id,
        session=active_session,
        diff_report=diff_rep,
    )
    console.print(f"[bold green]Yönetici HTML Raporu kaydedildi:[/] [dim]{report_file.name}[/dim]\n")
    return active_session.scan_id


# ═════════════════════════════════════════════════════════════════════════════
# MODÜL İŞLEYİCİLERİ
# ═════════════════════════════════════════════════════════════════════════════

def run_google_dork() -> None:
    console.print("\n[bold #d946ef]=== [1] GOOGLE DORK RECON GENERATOR ===[/bold #d946ef]\n")
    domain = Prompt.ask("[bold white]Hedef Domain / Şirket Adı[/bold white]")
    if not domain:
        return
    dorks = [
        ("Login / Admin Panelleri", f"site:{domain} inurl:admin | inurl:login | inurl:adminlogin"),
        ("Açık Dizinler (Directory Listing)", f'site:{domain} intitle:"index of /"'),
        ("Kritik Konfigürasyon Dosyaları", f"site:{domain} ext:env | ext:yml | ext:json | ext:conf"),
        ("Veritabanı ve SQL Yedekleri", f"site:{domain} ext:sql | ext:db | ext:sqlite | ext:bak"),
        ("Herkese Açık Belgeler", f"site:{domain} ext:doc | ext:docx | ext:pdf | ext:xls | ext:xlsx"),
        ("PHP Bilgi & Debug Sayfaları", f'site:{domain} "phpinfo()" | inurl:info.php'),
        ("Gizli API Endpointleri", f"site:{domain} inurl:api | inurl:v1 | inurl:graphql"),
    ]
    table = Table(title=f"Google Dork Sorguları: {domain}", border_style="#d946ef")
    table.add_column("Kategori", style="bold #ec4899")
    table.add_column("Google Dork Sorgusu", style="bold white")
    for cat, query in dorks:
        table.add_row(cat, query)
    console.print(table)


def run_username() -> None:
    console.print("\n[bold #d946ef]=== [2] USERNAME LOOKUP (40+ PLATFORM) ===[/bold #d946ef]\n")
    target = Prompt.ask("[bold white]Hedef Kullanıcı Adı[/bold white]")
    if not target:
        return
    results = asyncio.run(lookup_username(target, show_progress=True))
    display_username_results(results)
    _persist_and_diff("username", target, username_to_dict(results))


def run_email() -> None:
    console.print("\n[bold #d946ef]=== [3] EMAIL OSINT & BREACH LOOKUP ===[/bold #d946ef]\n")
    email = Prompt.ask("[bold white]Hedef E-posta Adresi[/bold white]")
    if not email:
        return
    with console.status("[bold #d946ef]E-posta, MX ve servis kayıtları taranıyor...[/bold #d946ef]", spinner="dots"):
        res = asyncio.run(analyze_email(email))
    if "error" not in res:
        _persist_and_diff("email", email, res)


def run_phone() -> None:
    console.print("\n[bold #d946ef]=== [4] PHONE NUMBER LOOKUP (E.164 / 120+ ÜLKE) ===[/bold #d946ef]\n")
    phone = Prompt.ask("[bold white]Telefon Numarası (Örn: +905321234567)[/bold white]")
    if not phone:
        return
    res = analyze_phone(phone)
    _persist_and_diff("phone", phone, res)


def run_full_recon() -> None:
    console.print("\n[bold #10b981]=== [5] FULL TARGET RECON (OTOMATİK ÇOKLU MODÜL) ===[/bold #10b981]\n")
    target = Prompt.ask("[bold white]Hedef (Domain, URL, IP, E-posta, Kullanıcı Adı veya Dosya)[/bold white]")
    if not target:
        return
    with console.status("[bold #10b981]Hedef tipi algılanıyor ve tüm ilgili pasif modüller yürütülüyor...[/bold #10b981]", spinner="dots"):
        session, rows = asyncio.run(run_full_target_recon(target))
    display_batch_summary(session, rows)
    _persist_and_diff(session.module, target, {"steps": rows, "outputs": session.raw_result}, session=session)


def run_domain() -> None:
    console.print("\n[bold #d946ef]=== [6] FULL-STACK WEB TECH, SSL, SECURITY.TXT & .MAP ===[/bold #d946ef]\n")
    url = Prompt.ask("[bold white]Hedef URL (Örn: https://example.com)[/bold white]")
    if not url:
        return
    with console.status("[bold #d946ef]Web sitesi, SSL, DNS, teknolojiler ve .map dosyaları analiz ediliyor...[/bold #d946ef]", spinner="dots"):
        data = asyncio.run(scrape_target(url))
    if "error" in data and not data.get("title"):
        console.print(f"[red]Hata: {data['error']}[/red]")
        return
    _persist_and_diff("web_recon", data.get("url", url), data)


def run_ip() -> None:
    console.print("\n[bold #d946ef]=== [7] IP, ASN & RDAP NETWORK RECON ===[/bold #d946ef]\n")
    target = Prompt.ask("[bold white]Hedef IP veya Domain (Örn: 1.1.1.1)[/bold white]")
    if not target:
        return
    with console.status("[bold #d946ef]HTTPS Geo, PTR DNS ve RDAP CIDR verileri çözümleniyor...[/bold #d946ef]", spinner="dots"):
        data = asyncio.run(lookup_ip(target))
    _persist_and_diff("ip", target, data)


def run_discord() -> None:
    console.print("\n[bold #d946ef]=== [8] DISCORD SERVER RECON ===[/bold #d946ef]\n")
    invite = Prompt.ask("[bold white]Discord Davet Kodu veya Linki (Örn: discord.gg/cyber)[/bold white]")
    if not invite:
        return
    code = invite.split("/")[-1].strip()
    with console.status("[bold #d946ef]Discord API sorgulanıyor...[/bold #d946ef]", spinner="dots"):
        res = asyncio.run(
            http_client.get(f"https://discord.com/api/v9/invites/{code}?with_counts=true", module="default", timeout=8.0)
        )
    d = res.safe_json() if res.status_code == 200 else None
    if isinstance(d, dict) and d.get("guild"):
        guild = d.get("guild", {})
        table = Table(title=f"Discord Sunucusu: {guild.get('name')}", border_style="#d946ef")
        table.add_column("Özellik", style="bold #ec4899")
        table.add_column("Değer", style="white")
        table.add_row("Sunucu Adı", guild.get("name", "-"))
        table.add_row("Sunucu ID", guild.get("id", "-"))
        table.add_row("Açıklama", guild.get("description") or "Yok")
        table.add_row("Toplam Üye", str(d.get("approximate_member_count", 0)))
        table.add_row("Aktif / Online", str(d.get("approximate_presence_count", 0)))
        console.print(table)
    else:
        console.print(f"[red]Geçersiz davet veya sunucu bulunamadı ({res.error or res.status_code})[/red]")


def run_robots() -> None:
    console.print("\n[bold #d946ef]=== [9] SITE ROBOTS.TXT, SITEMAP & SECURITY.TXT ===[/bold #d946ef]\n")
    domain = Prompt.ask("[bold white]Hedef Domain (Örn: example.com)[/bold white]")
    if not domain:
        return
    if not domain.startswith(("http://", "https://")):
        domain = "https://" + domain
    paths = ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]

    async def _fetch_paths():
        return await asyncio.gather(
            *(http_client.get(domain.rstrip("/") + p, module="web_recon", timeout=6.0) for p in paths)
        )

    with console.status("[bold #d946ef]Kritik sistem dosyaları kontrol ediliyor...[/bold #d946ef]", spinner="dots"):
        responses = asyncio.run(_fetch_paths())
    for p, resp in zip(paths, responses):
        if resp.status_code == 200:
            console.print(f"[bold green][+] BULUNDU:[/] [cyan]{domain.rstrip('/') + p}[/cyan]")
            console.print(Panel(resp.text[:350].strip(), title=p, border_style="#d946ef"))
        else:
            console.print(f"[dim][-] Bulunamadı: {p} ({resp.status_code or resp.error})[/dim]")


def run_github() -> None:
    console.print("\n[bold #d946ef]=== [10] GITHUB DEEP PROFILER ===[/bold #d946ef]\n")
    user = Prompt.ask("[bold white]GitHub Kullanıcı Adı (Örn: torvalds)[/bold white]")
    if not user:
        return
    from modules.username_lookup import _fetch_github_metadata

    with console.status("[bold #d946ef]GitHub API & açık event kayıtları sorgulanıyor...[/bold #d946ef]", spinner="dots"):
        meta = asyncio.run(_fetch_github_metadata(user))
    if meta:
        table = Table(title=f"GitHub Profili: {user}", border_style="#d946ef")
        table.add_column("Alan", style="bold #ec4899")
        table.add_column("Değer", style="white")
        for k, label in [
            ("name", "İsim"), ("bio", "Biyografi"), ("company", "Şirket"), ("location", "Konum"),
            ("public_repos", "Açık Repolar"), ("followers", "Takipçi"), ("blog", "Blog / Site"), ("emails", "Açık E-postalar"),
        ]:
            val = meta.get(k)
            if isinstance(val, list):
                val = ", ".join(val)
            table.add_row(label, str(val) if val not in (None, "") else "Yok")
        console.print(table)
    else:
        console.print("[red]GitHub kullanıcısı bulunamadı veya API limiti doldu.[/red]")


def run_darkweb() -> None:
    console.print("\n[bold #d946ef]=== [11] DARK WEB (.ONION) SEARCH ===[/bold #d946ef]\n")
    query = Prompt.ask("[bold white]Tor Arama Kelimesi[/bold white]")
    if not query:
        return
    with console.status("[bold #d946ef]Ahmia .onion indeksleri taranıyor...[/bold #d946ef]", spinner="dots"):
        results = asyncio.run(search_darkweb(query))
    if results:
        _persist_and_diff("darkweb", query, results)
    else:
        console.print("[yellow]Sonuç bulunamadı.[/yellow]")


def run_geoint() -> None:
    console.print("\n[bold #d946ef]=== [12] GEOINT COORDINATE LOOKUP ===[/bold #d946ef]\n")
    lat = Prompt.ask("[bold white]Enlem (Lat)[/bold white]", default="41.0082")
    lon = Prompt.ask("[bold white]Boylam (Lon)[/bold white]", default="28.9784")
    with console.status("[bold #d946ef]Koordinatlar çözümleniyor...[/bold #d946ef]", spinner="dots"):
        data = asyncio.run(lookup_coords(lat, lon))
    if data and "error" not in data:
        _persist_and_diff("geoint", f"{lat},{lon}", data)


def run_subdomains() -> None:
    console.print("\n[bold #d946ef]=== [13] PASSIVE SUBDOMAIN, DNS & CNAME TAKEOVER ===[/bold #d946ef]\n")
    domain = Prompt.ask("[bold white]Hedef Domain (Örn: example.com)[/bold white]")
    if not domain:
        return
    with console.status("[bold #d946ef]crt.sh, HackerTarget, OTX, Wayback CDX ve DNS kayıtları taranıyor...[/bold #d946ef]", spinner="dots"):
        res = asyncio.run(discover_subdomains(domain))
    _persist_and_diff("subdomains", domain, res)


def run_exif() -> None:
    console.print("\n[bold #d946ef]=== [14] MEDYA (EXIF) & DOKÜMAN (PDF/DOCX/XLSX) FORENSICS ===[/bold #d946ef]\n")
    path = Prompt.ask("[bold white]Dosya Yolu (JPG, PNG, TIFF, PDF, DOCX, XLSX)[/bold white]")
    if not path:
        return
    clean_path = path.strip("\"'")
    res = extract_metadata(clean_path)
    if res.get("metadata_found") or res.get("exif_found"):
        _persist_and_diff("exif", Path(clean_path).name, res)


def run_reports() -> None:
    console.print("\n[bold #d946ef]=== [15] RAPOR VE İSTİHBARAT ARŞİVİ ===[/bold #d946ef]\n")
    files = sorted([f for f in REPORTS_DIR.glob("*.*") if f.name != ".gitkeep"], key=os.path.getmtime, reverse=True)
    if not files:
        console.print("[dim]Kayıtlı rapor bulunmuyor.[/dim]\n")
        return
    table = Table(title="Mevcut Rapor & Dışa Aktarım Dosyaları", border_style="#d946ef")
    table.add_column("No", style="bold #ec4899")
    table.add_column("Dosya Adı", style="white")
    table.add_column("Boyut", style="dim")
    table.add_column("Tür", style="cyan")
    for i, f in enumerate(files[:20], 1):
        name_l = f.name.lower()
        ext = (
            "STIX 2.1 Bundle" if name_l.endswith(".stix.json")
            else "MISP Event JSON" if name_l.endswith(".misp.json")
            else "GraphML (Gephi/Neo4j)" if name_l.endswith(".graphml")
            else "Executive HTML (PDF)" if f.suffix == ".html"
            else "CSV Table" if f.suffix == ".csv"
            else "JSON Raw Data"
        )
        table.add_row(str(i), f.name, f"{f.stat().st_size / 1024:.1f} KB", ext)
    console.print(table)


def run_cybernotes() -> None:
    console.print("\n[bold #d946ef]=== [16] DIOSINT v4.0 HIZLI KOMUT KILAVUZU ===[/bold #d946ef]\n")
    console.print("""
[bold #ec4899]1. FULL TARGET RECON & RDAP / WHOIS:[/]
   [white]diosint recon -t example.com --diff --export stix,misp,graphml[/white]
   [white]diosint rdap -t example.com --diff[/white]

[bold #ec4899]2. TOPLU HEDEF TARAMA & WEBHOOK İZLEME:[/]
   [white]diosint batch --targets-file targets.txt --module auto --export graphml[/white]
   [white]diosint subdomains -t example.com --diff --diff-out --webhook https://discord.com/api/webhooks/...[/white]

[bold #ec4899]3. DIOSINT STUDIO WEB DASHBOARD & TEŞHİS:[/]
   [white]diosint web --port 8080[/white]
   [white]diosint doctor[/white]
   [white]diosint --raw-json phone -t +905321234567 | jq .[/white]
    """)


def run_pivot_interactive() -> None:
    console.print("\n[bold #38bdf8]=== [17] OTOMATİK ZİNCİRLEME TARAMA (--pivot) ===[/bold #38bdf8]\n")
    mod = Prompt.ask(
        "[bold white]Başlangıç Modülü[/bold white]",
        choices=["username", "email", "subdomains", "ip", "web_recon", "exif"],
        default="username",
    )
    target = Prompt.ask("[bold white]Başlangıç Hedefi[/bold white]")
    if not target:
        return
    raw_depth = Prompt.ask("[bold white]Maksimum Pivot Derinliği (1-3)[/bold white]", default=str(PIVOT_MAX_DEPTH))
    try:
        depth = max(1, min(4, int(raw_depth)))
    except ValueError:
        depth = PIVOT_MAX_DEPTH
        console.print(f"[yellow]Geçersiz derinlik değeri, varsayılan ({depth}) kullanılıyor.[/yellow]")
    with console.status("[bold #38bdf8]Zincirleme korelasyon taraması yürütülüyor...[/bold #38bdf8]", spinner="dots"):
        res = asyncio.run(run_pivot_pipeline(mod, target, max_depth=depth))
    display_pivot_summary(res)
    _persist_and_diff(res.session.module, target, res.to_dict(), session=res.session)
    if Confirm.ask("STIX 2.1, MISP ve GraphML dışa aktarımları oluşturulsun mu?", default=True):
        for fmt, path in export_session(res.session, ["stix", "misp", "graphml"]).items():
            console.print(f"[green]  + {fmt.upper()}:[/] {path}")


def run_history_and_diff() -> None:
    console.print("\n[bold #38bdf8]=== [18] TARAMA GEÇMİŞİ & DEĞİŞİKLİK ANALİZİ (--diff) ===[/bold #38bdf8]\n")
    scans = db.list_scans(limit=20)
    if not scans:
        console.print("[yellow]Henüz kayıtlı tarama oturumu yok.[/yellow]\n")
        return
    table = Table(title="Son 20 Tarama Oturumu (SQLite)", border_style="cyan")
    table.add_column("No", style="bold #ec4899", width=4)
    table.add_column("Scan ID", style="bold cyan")
    table.add_column("Modül", style="magenta")
    table.add_column("Hedef", style="white")
    table.add_column("Zaman", style="dim")
    table.add_column("Varlık/Bulgu", justify="center")
    for idx, s in enumerate(scans, 1):
        table.add_row(str(idx), s["scan_id"], s["module"], s["target"], str(s["timestamp"])[:19], f"{s['entity_count']}/{s['finding_count']}")
    console.print(table)

    if len(scans) >= 2 and Confirm.ask("\nİki taramayı --diff ile karşılaştırmak ister misiniz?", default=False):
        b_id = Prompt.ask("Önceki (Baseline) Scan ID", default=scans[1]["scan_id"])
        c_id = Prompt.ask("Güncel (Current) Scan ID", default=scans[0]["scan_id"])
        s_base = db.get_scan(b_id)
        s_curr = db.get_scan(c_id)
        if s_base and s_curr:
            display_diff_report(compare_scans(s_base, s_curr))
        else:
            console.print("[red]Geçersiz Scan ID.[/red]")


def run_export_interactive() -> None:
    console.print("\n[bold #38bdf8]=== [19] STIX 2.1 / MISP / GRAPHML DIŞA AKTARIM ===[/bold #38bdf8]\n")
    scans = db.list_scans(limit=10)
    if not scans:
        console.print("[yellow]Dışa aktarılacak tarama oturumu bulunamadı.[/yellow]\n")
        return
    for s in scans:
        console.print(f"  • [cyan]{s['scan_id']}[/] — {s['module']} ({s['target']})")
    scan_id = Prompt.ask("\n[bold white]Scan ID[/bold white]", default=scans[0]["scan_id"])
    fmt_raw = Prompt.ask("[bold white]Formatlar (stix, misp, graphml)[/bold white]", default="stix,misp,graphml")
    session = db.get_scan(scan_id)
    if not session:
        console.print("[red]Tarama bulunamadı.[/red]")
        return
    for fmt_name, out_path in export_session(session, [f.strip().lower() for f in fmt_raw.split(",") if f.strip()]).items():
        console.print(f"[bold green][+] {fmt_name.upper()} kaydedildi:[/] {out_path}")


def run_plugins_and_cache() -> None:
    console.print("\n[bold #38bdf8]=== [20] EKLENTİ, YAML KURAL & TTL ÖNBELLEK YÖNETİMİ ===[/bold #38bdf8]\n")
    info = plugin_manager.summary()
    cstats = response_cache.stats()
    console.print(
        Panel(
            f"[bold cyan]YAML Platform Kuralları:[/] {info['platforms_count']}\n"
            f"[bold cyan]YAML Teknoloji İmzaları:[/] {info['tech_signatures_count']}\n"
            f"[bold cyan]Takeover Parmak İzleri:[/] {info['takeover_fingerprints_count']}\n"
            f"[bold cyan]Keşfedilen Eklentiler:[/] {len(info['plugins'])}\n"
            f"[bold cyan]Önbellek Durumu:[/] {'Aktif' if cstats['enabled'] else 'Kapalı'} "
            f"(Aktif Kayıt: {cstats['active_entries']}, TTL: {cstats['default_ttl_seconds']}s)",
            title="Sistem Özeti",
            border_style="cyan",
        )
    )
    action = Prompt.ask(
        "[bold white]İşlem seçin[/bold white]",
        choices=["geri", "eklenti-calistir", "onbellek-ac-kapa", "onbellek-temizle"],
        default="geri",
    )
    if action == "onbellek-ac-kapa":
        configure_http_client(use_cache=not response_cache.enabled)
        console.print(f"[green]Önbellek durumu güncellendi: {'Aktif' if response_cache.enabled else 'Kapalı'}[/green]")
    elif action == "onbellek-temizle":
        cnt = response_cache.clear()
        console.print(f"[green]{cnt} önbellek kaydı temizlendi.[/green]")
    elif action == "eklenti-calistir" and info["plugins"]:
        names = [p["name"] for p in info["plugins"]]
        pname = Prompt.ask("Eklenti Adı", choices=names, default=names[0])
        tgt = Prompt.ask("Hedef")
        res = asyncio.run(plugin_manager.run_plugin(pname, tgt))
        console.print(Panel(str(res), title=f"Eklenti: {pname}", border_style="green"))
        _persist_and_diff(f"plugin:{pname}", tgt, res)


def run_rdap_interactive() -> None:
    console.print("\n[bold #38bdf8]=== [21] PASİF RDAP / WHOIS İSTİHBARATI ===[/bold #38bdf8]\n")
    target = Prompt.ask("[bold white]Hedef Domain veya IP (Örn: example.com)[/bold white]")
    if not target:
        return
    with console.status("[bold #38bdf8]RDAP kayıt otoritesi sorgulanıyor...[/bold #38bdf8]", spinner="dots"):
        res = asyncio.run(lookup_rdap(target))
    if "error" not in res:
        _persist_and_diff("rdap", target, res)


def run_batch_interactive() -> None:
    console.print("\n[bold #10b981]=== [22] TOPLU HEDEF TARAMASI (--targets-file) ===[/bold #10b981]\n")
    fpath = Prompt.ask("[bold white]Hedef listesi dosya yolu (Örn: targets.txt)[/bold white]")
    if not fpath:
        return
    mod = Prompt.ask("[bold white]Modül[/bold white]", default="auto")
    try:
        targets = load_targets_file(fpath.strip("\"'"))
    except Exception as exc:
        console.print(f"[red]Hata: {exc}[/red]")
        return
    session, rows = asyncio.run(run_batch_scan(targets, module=mod))
    display_batch_summary(session, rows)
    _persist_and_diff(session.module, Path(fpath).name, {"targets": rows, "outputs": session.raw_result}, session=session)


def run_studio_interactive() -> None:
    console.print(f"\n[bold #f59e0b]=== [23] DIOSINT STUDIO WEB DASHBOARD (http://{STUDIO_HOST}:{STUDIO_PORT}) ===[/bold #f59e0b]\n")
    console.print("[dim]Sunucuyu durdurup menüye dönmek için Ctrl+C tuşlarına basın...[/dim]\n")
    from web.studio_app import run_studio

    try:
        run_studio(host=STUDIO_HOST, port=STUDIO_PORT)
    except KeyboardInterrupt:
        console.print("\n[yellow]DIOSINT Studio durduruldu.[/yellow]")


def run_doctor_interactive() -> None:
    console.print("\n[bold #10b981]=== [24] SİSTEM TEŞHİSİ (DIOSINT DOCTOR) ===[/bold #10b981]\n")
    display_doctor_report(run_doctor())


def run_active_interactive() -> None:
    from modules.active_recon import print_active_warning, run_active_recon

    console.print("\n[bold red]=== [25] ACTIVE RECON (YETKİLİ AKTİF KEŞİF) ===[/bold red]\n")
    target = Prompt.ask("[bold white]İzinli Hedef Domain, URL veya IP (Örn: example.com)[/bold white]")
    if not target:
        return
    print_active_warning(target)
    if not Confirm.ask(
        f"[bold red]'{target}' hedefi üzerinde yazılı/resmi tarama izniniz olduğunu onaylıyor musunuz?[/bold red]",
        default=False,
    ):
        console.print("[yellow]Aktif tarama iptal edildi. Hedefe hiçbir paket gönderilmedi.[/yellow]\n")
        return

    with console.status("[bold red]Yetkili aktif HTTP/TCP/TLS/Wildcard taraması yürütülüyor...[/bold red]", spinner="dots"):
        res = asyncio.run(run_active_recon(target, authorized=True))
    _persist_and_diff("active_recon", target, res)


def run_cyber_case_interactive() -> None:
    console.print(f"\n[bold #22d3ee]=== [26] {t('case_title')} ===[/bold #22d3ee]\n")
    seeds = collect_case_seeds_interactive()
    if not seeds.has_any_seed():
        console.print(f"[yellow]{t('case_no_input')}[/yellow]\n")
        return
    with console.status("[bold cyan]Vaka göstergeleri taranıyor ve çapraz korelasyon kuruluyor...[/bold cyan]", spinner="dots"):
        session, meta = asyncio.run(run_cyber_case(seeds, max_pivot_depth=1))
    display_case_dossier(session, meta)
    _persist_and_diff(session.module, session.target, session.raw_result, session=session)
    if Confirm.ask("STIX 2.1, MISP ve GraphML dışa aktarımları üretilsin mi?", default=True):
        for fmt, path in export_session(session, ["stix", "misp", "graphml"]).items():
            console.print(f"[green]  + {fmt.upper()}:[/] {path}")


def run_anon_mode_interactive() -> None:
    console.print("\n[bold yellow]=== [27] ANONİM MOD / OPSEC (FAIL-CLOSED TOR SOCKS5h) ===[/bold yellow]\n")
    info = opsec.status_dict()
    console.print(
        Panel(
            f"[bold cyan]Mevcut Durum:[/] {opsec.status_label()}\n"
            f"[dim]{info['mac_layer_note']}[/dim]",
            border_style="yellow",
        )
    )
    if opsec.anonymous_mode:
        if Confirm.ask("Anonim Modu kapatmak ister misiniz?", default=False):
            opsec.disable()
            console.print("[yellow]Anonim Mod kapatıldı.[/yellow]\n")
        return

    proxy_in = Prompt.ask("Tor SOCKS5h Proxy Adresi", default="socks5h://127.0.0.1:9050")
    try:
        opsec.enable(proxy_url=proxy_in, verify_tor=True, ephemeral=True)
        console.print(f"[bold green][+] {t('anon_on')}[/bold green]\n")
    except AnonymousModeError as exc:
        console.print(f"[bold red]{exc}[/bold red]\n")


def run_demo_interactive() -> None:
    console.print(f"\n[bold #a855f7]=== [28] {t('demo_title')} ===[/bold #a855f7]\n")
    run_offline_demo(export_files=True, display=True)


def run_language_switch() -> None:
    new_lang = "en" if get_language() == "tr" else "tr"
    set_language(new_lang, persist=True)
    console.print(f"\n[bold green]{t('lang_switched')}[/bold green]\n")


# ── Ana Döngü ────────────────────────────────────────────────────────────────

def main() -> None:
    choose_startup_language()
    while True:
        clear_screen()
        render_banner()
        render_menu()

        try:
            choice = Prompt.ask(f"[bold white]{t('input_prompt')}[/bold white]").strip()
        except (KeyboardInterrupt, EOFError):
            console.print(f"\n[red]{t('goodbye')}[/red]")
            break

        if choice in ("0", "00", "exit", "quit", "q"):
            console.print(f"\n[bold #d946ef]{t('goodbye')}[/bold #d946ef]\n")
            break

        handlers = {
            "1": run_google_dork,
            "2": run_username,
            "3": run_email,
            "4": run_phone,
            "5": run_full_recon,
            "6": run_domain,
            "7": run_ip,
            "8": run_discord,
            "9": run_robots,
            "10": run_github,
            "11": run_darkweb,
            "12": run_geoint,
            "13": run_subdomains,
            "14": run_exif,
            "15": run_reports,
            "16": run_cybernotes,
            "17": run_pivot_interactive,
            "18": run_history_and_diff,
            "19": run_export_interactive,
            "20": run_plugins_and_cache,
            "21": run_rdap_interactive,
            "22": run_batch_interactive,
            "23": run_studio_interactive,
            "24": run_doctor_interactive,
            "25": run_active_interactive,
            "26": run_cyber_case_interactive,
            "27": run_anon_mode_interactive,
            "28": run_demo_interactive,
            "29": run_language_switch,
        }

        handler = handlers.get(choice)
        if handler is None:
            console.print(f"[red]{t('invalid_choice')}[/red]")
        else:
            try:
                handler()
            except KeyboardInterrupt:
                console.print(f"\n[yellow]{t('op_cancelled')}[/yellow]")
            except Exception as exc:
                logger.exception("Terminal menü hatası (seçim=%s): %s", choice, exc)
                console.print(
                    Panel(
                        f"[bold red]{t('unexpected_error')}[/]\n{exc}\n"
                        f"[dim]{t('error_logged')}[/dim]",
                        title="Error Shield",
                        border_style="red",
                    )
                )

        console.print(f"[dim]{t('press_enter')}[/dim]", end="")
        try:
            input()
        except Exception:
            pass


if __name__ == "__main__":
    main()
