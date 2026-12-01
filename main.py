"""
main.py — DIOSINT v4.0 OSINT Analiz, Korelasyon & Studio Çerçevesi CLI
======================================================================
Typer + Rich tabanlı kurumsal komut satırı arayüzü.
v4.0 yenilikleri:
- Global --verbose (audit log) ve --raw-json (jq / pipeline uyumlu saf JSON stdout)
- Pasif RDAP / WHOIS (`rdap`)
- Toplu hedef taraması (`batch --targets-file`) ve tam hedef keşfi (`recon`)
- Sistem sağlık teşhisi (`doctor`)
- Yerel Web Dashboard: DIOSINT Studio (`web`)
- --diff-out bağımsız değişiklik raporu ve --webhook (Discord/Slack/Telegram) bildirimi
- Premium Yönetici HTML Raporu (KPI, güven skoru çubuğu, filtreli tablo, Print-to-PDF)
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Optional

if sys.platform == "win32" and "pytest" not in sys.modules:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import typer
from rich.panel import Panel
from rich.table import Table

from config import CACHE_TTL_SECONDS, PIVOT_MAX_DEPTH, REPORTS_DIR, STUDIO_HOST, STUDIO_PORT, VERSION, console
from core.batch_engine import display_batch_summary, load_targets_file, run_batch_scan, run_full_target_recon
from core.database import db
from core.diff_engine import compare_scans, display_diff_report
from core.doctor import display_doctor_report, run_doctor
from core.models import ScanSession
from core.normalizer import build_scan_session
from core.pivot_engine import display_pivot_summary, run_pivot_pipeline
from core.plugin_manager import plugin_manager
from utils.cache_manager import response_cache
from utils.exporters import export_session
from utils.http_client import configure_http_client
from utils.logger import configure_logging, logger
from utils.output_handler import load_report, save_diff_report, save_report
from utils.validators import is_valid_ip, is_valid_scan_id
from utils.webhooks import notify_diff_changes

# ── Runtime State ──────────────────────────────────────────────────────────

RUNTIME_STATE: dict[str, bool] = {"raw_json": False, "verbose": False}

app = typer.Typer(
    name="diosint",
    help=f"DIOSINT v{VERSION} — Enterprise OSINT Analiz, Korelasyon, Değişiklik Takibi ve Studio Çerçevesi",
    rich_markup_mode="rich",
    no_args_is_help=True,
    add_completion=False,
)

BANNER = rf"""
[bold cyan]
 ____  _           _       _   
|  _ \(_) ___  ___(_)_ __ | |_ 
| | | | |/ _ \/ __| | '_ \| __|
| |_| | | (_) \__ \ | | | | |_ 
|____/|_|\___/|___/_|_| |_|\__|
[/bold cyan]
[dim]  Diosint Intelligence & Correlation Framework v{VERSION}  |  github.com/kayradivrik/DIOSINT[/dim]
[dim red]Bu araç yalnızca yasal güvenlik testleri, sızma testi izin belgeli sistemler ve eğitim amaçlı geliştirilmiştir.[/dim red]
[dim red]İzinsiz hedeflere karşı kullanımında tüm yasal sorumluluk kullanıcıya aittir.[/dim red]
"""


@app.callback()
def main_callback(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Ayrıntılı debug/audit loglarını aç"),
    raw_json: bool = typer.Option(False, "--raw-json", help="Yalnızca saf JSON çıktısı üret (jq/pipeline uyumlu)"),
    lang: Optional[str] = typer.Option(None, "--lang", help="Arayüz dili: tr | en"),
    anon: bool = typer.Option(False, "--anon", help="Fail-Closed Anonim Mod (Tor socks5h:// zorunlu, sıfır disk önbelleği/log)"),
    tor_proxy: Optional[str] = typer.Option(None, "--tor-proxy", help="Özel Tor SOCKS5h proxy adresi (varsayılan: socks5h://127.0.0.1:9050)"),
) -> None:
    from utils.i18n import load_saved_language, set_language
    from utils.opsec import AnonymousModeError, opsec

    if lang:
        try:
            set_language(lang, persist=False)
        except ValueError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(2)
    else:
        load_saved_language()

    RUNTIME_STATE["verbose"] = verbose
    RUNTIME_STATE["raw_json"] = raw_json
    configure_logging(verbose=verbose, quiet=raw_json)
    console.quiet = raw_json

    if anon:
        try:
            opsec.enable(proxy_url=tor_proxy, verify_tor=True, ephemeral=True)
        except AnonymousModeError as exc:
            console.print(f"[bold red]{exc}[/bold red]")
            raise typer.Exit(1)


def print_banner() -> None:
    if RUNTIME_STATE["raw_json"]:
        return
    from utils.i18n import get_language, t
    from utils.opsec import opsec
    from utils.proxy_manager import proxy_manager

    console.print(BANNER)
    if get_language() == "en":
        console.print(f"[dim red]{t('disclaimer_1')}[/dim red]")
        console.print(f"[dim red]{t('disclaimer_2')}[/dim red]")
    cache_state = "Off" if not response_cache.enabled else f"On (TTL: {response_cache.default_ttl}s)"
    opsec_lbl = f"[bold yellow]{opsec.status_label()}[/bold yellow]" if opsec.anonymous_mode else opsec.status_label()
    console.print(
        f"[dim]Proxy: {proxy_manager.status()}  |  Cache: {cache_state}  |  OPSEC:[/dim] {opsec_lbl}  [dim]|  Lang: {get_language().upper()}[/dim]\n"
    )


def _emit_raw_json(payload: Any) -> None:
    if RUNTIME_STATE["raw_json"]:
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2, default=str) + "\n")


def _apply_runtime_cache(no_cache: bool, cache_ttl: Optional[int]) -> None:
    configure_http_client(
        use_cache=not no_cache,
        cache_ttl=cache_ttl if cache_ttl is not None else CACHE_TTL_SECONDS,
    )


def _parse_export_formats(export: Optional[str]) -> list[str]:
    if not export:
        return []
    valid = {"stix", "misp", "graphml"}
    formats = [f.strip().lower() for f in export.split(",") if f.strip()]
    invalid = [f for f in formats if f not in valid]
    if invalid:
        console.print(f"[red]Desteklenmeyen export formatı: {', '.join(invalid)}. Geçerliler: stix, misp, graphml[/]")
        raise typer.Exit(2)
    return formats


def _finalize_scan(
    *,
    module_name: str,
    target: str,
    raw_data: Any,
    output: str,
    diff: bool = False,
    baseline_scan: Optional[str] = None,
    diff_out: bool = False,
    webhook: Optional[str] = None,
    pivot: bool = False,
    max_depth: int = PIVOT_MAX_DEPTH,
    export: Optional[str] = None,
    precomputed_session: Optional[ScanSession] = None,
) -> ScanSession:
    """Tarama sonrası ortak pipeline: pivot -> SQLite kayıt -> diff/webhook -> Executive HTML/JSON -> STIX/MISP/GraphML."""
    if precomputed_session is not None:
        session = precomputed_session
        report_payload: Any = raw_data
        effective_module = session.module
    elif pivot:
        console.print(f"\n[bold magenta]⚡ --pivot zincirleme tarama başlatılıyor (max_depth={max_depth})...[/]")
        pivot_res = asyncio.run(
            run_pivot_pipeline(module_name, target, max_depth=max_depth, initial_result=raw_data)
        )
        display_pivot_summary(pivot_res)
        session = pivot_res.session
        report_payload = pivot_res.to_dict()
        effective_module = session.module
    else:
        session = build_scan_session(module_name, target, raw_data)
        report_payload = raw_data
        effective_module = module_name

    previous_session: Optional[ScanSession] = None
    if diff:
        if baseline_scan:
            if is_valid_scan_id(baseline_scan):
                previous_session = db.get_scan(baseline_scan)
            else:
                console.print(f"[red]Geçersiz scan_id: {baseline_scan}[/]")
        else:
            previous_session = db.get_latest_scan(target, module=effective_module)

    db.save_scan(session)
    logger.info("Tarama kaydedildi: scan_id=%s module=%s target=%s", session.scan_id, effective_module, target)
    console.print(f"[dim]SQLite oturumu kaydedildi:[/] [bold cyan]{session.scan_id}[/]")

    diff_report = None
    if diff:
        if previous_session is None:
            console.print("[yellow][i] --diff için bu hedefte önceki tarama bulunamadı (bu tarama baz alındı).[/yellow]")
        else:
            diff_report = compare_scans(previous_session, session)
            display_diff_report(diff_report)
            if diff_out:
                d_paths = save_diff_report(diff_report)
                console.print(f"[bold green]Diff raporu kaydedildi:[/] {d_paths['html']} & {d_paths['json']}")
            if diff_report.has_changes and (webhook or True):
                wh_res = asyncio.run(notify_diff_changes(diff_report, webhook_url=webhook))
                for w in wh_res:
                    st = "[green]OK[/]" if w["ok"] else f"[red]HATA ({w.get('error')})[/]"
                    console.print(f"[dim]Webhook ({w['channel']}):[/] {st}")

    if output in ("json", "csv", "both"):
        path = save_report(
            report_payload if isinstance(report_payload, (list, dict)) else [report_payload],
            module_name=effective_module,
            target=target,
            fmt=output,
            scan_id=session.scan_id,
            session=session,
            diff_report=diff_report,
        )
        console.print(f"[bold green]Yönetici Raporu kaydedildi:[/] {path}")

    export_formats = _parse_export_formats(export)
    if export_formats:
        exported = export_session(session, export_formats)
        for fmt_name, exp_path in exported.items():
            console.print(f"[bold green]Dışa aktarıldı ({fmt_name.upper()}):[/] {exp_path}")

    _emit_raw_json(
        {
            "scan_id": session.scan_id,
            "module": effective_module,
            "target": target,
            "summary": session.summary,
            "diff": diff_report.to_dict() if diff_report else None,
            "results": report_payload,
        }
    )
    return session


def _is_ip(value: str) -> bool:
    return is_valid_ip(value)


# ── Core OSINT Commands ────────────────────────────────────────────────────

@app.command(name="username", help="Kullanıcı adını YAML kurallarıyla 40+ platformda canlı ilerleme ile ara")
def cmd_username(
    target: str = typer.Option(..., "--target", "-t", help="Aranacak kullanıcı adı"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Önceki taramayla değişiklikleri karşılaştır"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Karşılaştırılacak scan_id"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff JSON/HTML raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Değişiklikte bildirilecek Discord/Slack/JSON webhook URL"),
    pivot: bool = typer.Option(False, "--pivot", help="Bulunan e-posta/domain varlıklarına otomatik zincirle"),
    max_depth: int = typer.Option(PIVOT_MAX_DEPTH, "--max-depth", help="Pivot maksimum derinlik (1-4)"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.username_lookup import display_results, lookup_username, to_dict_list

    results = asyncio.run(lookup_username(target, show_progress=not RUNTIME_STATE["raw_json"]))
    display_results(results)
    _finalize_scan(
        module_name="username",
        target=target,
        raw_data=to_dict_list(results),
        output=output,
        diff=diff,
        baseline_scan=baseline,
        diff_out=diff_out,
        webhook=webhook,
        pivot=pivot,
        max_depth=max_depth,
        export=export,
    )


@app.command(name="ip", help="HTTPS-öncelikli IP, ASN, PTR ters DNS ve RDAP CIDR/Prefix analizi")
def cmd_ip(
    target: str = typer.Option(..., "--target", "-t", help="IP adresi veya domain"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    shodan: bool = typer.Option(False, "--shodan", help="Shodan'dan ek bilgi al"),
    diff: bool = typer.Option(False, "--diff", help="Önceki taramayla değişiklikleri karşılaştır"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Karşılaştırılacak scan_id"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Değişiklik bildirimi webhook URL"),
    pivot: bool = typer.Option(False, "--pivot", help="Koordinat/ters DNS varlıklarına otomatik zincirle"),
    max_depth: int = typer.Option(PIVOT_MAX_DEPTH, "--max-depth", help="Pivot maksimum derinlik"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.ip_lookup import lookup_ip

    data = asyncio.run(lookup_ip(target))
    if shodan:
        from api_clients.shodan_client import get_host_info

        console.print("\n[bold]Shodan sorgulanıyor...[/]")
        ip_addr = data.get("resolved_ips", [target])[0] if not _is_ip(target) else target
        data["shodan"] = asyncio.run(get_host_info(ip_addr))

    _finalize_scan(
        module_name="ip",
        target=target,
        raw_data=data,
        output=output,
        diff=diff,
        baseline_scan=baseline,
        diff_out=diff_out,
        webhook=webhook,
        pivot=pivot,
        max_depth=max_depth,
        export=export,
    )


@app.command(name="active", help="[YETKİLİ] Canlı HTTP probe, temel TCP port/banner, TLS SAN ve wildcard DNS taraması")
def cmd_active(
    target: str = typer.Option(..., "--target", "-t", help="İzinli hedef domain, URL veya IP"),
    authorized: bool = typer.Option(
        False,
        "--authorized",
        help="Bu hedef üzerinde yazılı/resmi tarama iznine sahip olduğunuzu beyan eder",
    ),
    ports: Optional[str] = typer.Option(
        None, "--ports", "-p", help="Virgülle ayrılmış port listesi (varsayılan: güvenli temel servis portları)"
    ),
    no_ports: bool = typer.Option(False, "--no-ports", help="TCP port kontrolünü atla"),
    no_http: bool = typer.Option(False, "--no-http", help="Canlı HTTP/HTTPS probing adımını atla"),
    no_tls: bool = typer.Option(False, "--no-tls", help="Derin TLS/SAN incelemesini atla"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Önceki aktif taramayla açık port/servis farklarını göster"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Değişiklik bildirimi webhook URL"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
) -> None:
    print_banner()
    from modules.active_recon import print_active_warning, run_active_recon

    if not RUNTIME_STATE["raw_json"]:
        print_active_warning(target)

    if not authorized:
        if RUNTIME_STATE["raw_json"]:
            console.print("[red]Aktif tarama için --authorized bayrağı zorunludur.[/red]")
            raise typer.Exit(2)
        confirmed = typer.confirm(
            f"'{target}' hedefi üzerinde doğrudan aktif tarama yapmak için resmi/yazılı izniniz olduğunu onaylıyor musunuz?",
            default=False,
        )
        if not confirmed:
            console.print("[yellow]Aktif tarama iptal edildi. Hedefe hiçbir paket gönderilmedi.[/yellow]")
            raise typer.Exit(0)

    port_list = None
    if ports:
        try:
            port_list = [int(p.strip()) for p in ports.split(",") if p.strip()]
        except ValueError:
            console.print("[red]Geçersiz port listesi. Örnek: --ports 80,443,22,8080[/red]")
            raise typer.Exit(2)

    result = asyncio.run(
        run_active_recon(
            target,
            authorized=True,
            ports=port_list,
            check_ports=not no_ports,
            check_http=not no_http,
            check_tls=not no_tls,
            display=not RUNTIME_STATE["raw_json"],
        )
    )
    _finalize_scan(
        module_name="active_recon",
        target=target,
        raw_data=result,
        output=output,
        diff=diff,
        diff_out=diff_out,
        webhook=webhook,
        export=export,
    )


@app.command(name="rdap", help="Pasif RDAP / WHOIS alan adı yaşı, registrar, nameserver ve IP CIDR analizi")
def cmd_rdap(
    target: str = typer.Option(..., "--target", "-t", help="Alan adı veya IP adresi"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Registrar/nameserver/süre değişimlerini karşılaştır"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Karşılaştırılacak scan_id"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Webhook URL"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.rdap_lookup import lookup_rdap

    result = asyncio.run(lookup_rdap(target, display=not RUNTIME_STATE["raw_json"]))
    _finalize_scan(
        module_name="rdap",
        target=target,
        raw_data=result,
        output=output,
        diff=diff,
        baseline_scan=baseline,
        diff_out=diff_out,
        webhook=webhook,
        export=export,
    )


@app.command(name="email", help="E-posta OSINT, DoH MX, HIBP sızıntı ve 12 servis hesap varlığı analizi")
def cmd_email(
    target: str = typer.Option(..., "--target", "-t", help="E-posta adresi"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Önceki taramayla karşılaştır"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Karşılaştırılacak scan_id"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Webhook URL"),
    pivot: bool = typer.Option(False, "--pivot", help="Kurumsal domain / GitHub profiline zincirle"),
    max_depth: int = typer.Option(PIVOT_MAX_DEPTH, "--max-depth", help="Pivot maksimum derinlik"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.email_osint import analyze_email

    result = asyncio.run(analyze_email(target))
    _finalize_scan(
        module_name="email",
        target=target,
        raw_data=result,
        output=output,
        diff=diff,
        baseline_scan=baseline,
        diff_out=diff_out,
        webhook=webhook,
        pivot=pivot,
        max_depth=max_depth,
        export=export,
    )


@app.command(name="phone", help="E.164 doğrulamalı 120+ ülke ve TR operatör/hat tipi telefon analizi")
def cmd_phone(
    target: str = typer.Option(..., "--target", "-t", help="Telefon numarası (örn: +905321234567)"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Önceki taramayla karşılaştır"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
) -> None:
    print_banner()
    from modules.phone_lookup import analyze_phone

    result = analyze_phone(target, display=not RUNTIME_STATE["raw_json"])
    _finalize_scan(
        module_name="phone",
        target=target,
        raw_data=result,
        output=output,
        diff=diff,
        export=export,
    )


@app.command(name="scrape", help="Web teknolojisi (55+ imza), SSL/TLS, DNS, robots/sitemap/security.txt ve .map analizi")
def cmd_scrape(
    target: str = typer.Option(..., "--target", "-t", help="Hedef URL veya Domain"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Önceki taramayla SSL/header/teknoloji farklarını göster"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Karşılaştırılacak scan_id"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Webhook URL"),
    pivot: bool = typer.Option(False, "--pivot", help="Çıkan IP ve e-postalara otomatik zincirle"),
    max_depth: int = typer.Option(PIVOT_MAX_DEPTH, "--max-depth", help="Pivot maksimum derinlik"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    from modules.scraper import scrape_target

    result = asyncio.run(scrape_target(target))
    _finalize_scan(
        module_name="web_recon",
        target=target,
        raw_data=result,
        output=output,
        diff=diff,
        baseline_scan=baseline,
        diff_out=diff_out,
        webhook=webhook,
        pivot=pivot,
        max_depth=max_depth,
        export=export,
    )


@app.command(name="subdomains", help="crt.sh, HackerTarget, OTX, Wayback CDX ve pasif DNS/CNAME takeover keşfi")
def cmd_subdomains(
    target: str = typer.Option(..., "--target", "-t", help="Hedef Domain"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Yeni/eksilen subdomain ve DNS değişikliklerini göster"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Karşılaştırılacak scan_id"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Değişiklik bildirimi webhook URL"),
    pivot: bool = typer.Option(False, "--pivot", help="Çözümlenen IP adreslerini IP modülüne zincirle"),
    max_depth: int = typer.Option(PIVOT_MAX_DEPTH, "--max-depth", help="Pivot maksimum derinlik"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.subdomain_recon import discover_subdomains

    result = asyncio.run(discover_subdomains(target))
    _finalize_scan(
        module_name="subdomains",
        target=target,
        raw_data=result,
        output=output,
        diff=diff,
        baseline_scan=baseline,
        diff_out=diff_out,
        webhook=webhook,
        pivot=pivot,
        max_depth=max_depth,
        export=export,
    )


@app.command(name="exif", help="Görsel (EXIF/GPS) ve doküman (PDF/DOCX/XLSX) meta veri forensics analizi")
def cmd_exif(
    file: Path = typer.Option(..., "--file", "-f", help="Görsel veya PDF/DOCX/XLSX dosya yolu"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Önceki analizle karşılaştır"),
    pivot: bool = typer.Option(False, "--pivot", help="GPS koordinatını GEOINT'e, e-postayı Email modülüne zincirle"),
    max_depth: int = typer.Option(PIVOT_MAX_DEPTH, "--max-depth", help="Pivot maksimum derinlik"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.metadata_extractor import extract_metadata

    result = extract_metadata(file)
    if result.get("metadata_found") or result.get("exif_found"):
        _finalize_scan(
            module_name="exif",
            target=str(file.name),
            raw_data=result,
            output=output,
            diff=diff,
            pivot=pivot,
            max_depth=max_depth,
            export=export,
        )
    else:
        _emit_raw_json(result)


@app.command(name="shodan", help="Shodan'da cihaz/servis ara")
def cmd_shodan(
    query: str = typer.Option(..., "--query", "-q", help="Shodan sorgusu"),
    limit: int = typer.Option(10, "--limit", "-l", help="Sonuç sayısı"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from api_clients.shodan_client import search_shodan

    result = asyncio.run(search_shodan(query, limit))
    if "error" not in result:
        _finalize_scan(module_name="shodan", target=query, raw_data=result, output=output, export=export)
    else:
        _emit_raw_json(result)


@app.command(name="vt", help="VirusTotal ile URL/domain analizi")
def cmd_virustotal(
    target: str = typer.Option(..., "--target", "-t", help="URL veya domain"),
    target_type: str = typer.Option("domain", "--type", help="domain | url"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from api_clients.virustotal_client import analyze_domain, analyze_url

    if target_type == "url":
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        result = asyncio.run(analyze_url(target))
    else:
        result = asyncio.run(analyze_domain(target))
    if "error" not in result:
        _finalize_scan(module_name="virustotal", target=target, raw_data=result, output=output, export=export)
    else:
        _emit_raw_json(result)


@app.command(name="darkweb", help="Dark Web'de (Ahmia) .onion arama yap")
def cmd_darkweb(
    query: str = typer.Option(..., "--query", "-q", help="Aranacak kelime/tag"),
    output: str = typer.Option("none", "--output", "-o", help="json | csv | both | none"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.darkweb import search_darkweb

    results = asyncio.run(search_darkweb(query))
    _finalize_scan(module_name="darkweb", target=query, raw_data=results, output=output, export=export)


@app.command(name="geoint", help="Koordinatlardan adres ve uydu bilgisi al")
def cmd_geoint(
    lat: str = typer.Option(..., "--lat", help="Enlem (Latitude)"),
    lon: str = typer.Option(..., "--lon", help="Boylam (Longitude)"),
    output: str = typer.Option("none", "--output", "-o", help="json | csv | both | none"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    from modules.geoint import lookup_coords

    data = asyncio.run(lookup_coords(lat, lon))
    if data and "error" not in data:
        _finalize_scan(module_name="geoint", target=f"{lat},{lon}", raw_data=data, output=output, export=export)
    else:
        _emit_raw_json(data)


# ── Enterprise Orchestration & v4.0 Studio Commands ────────────────────────

@app.command(name="recon", help="Full Target Recon: Hedef tipini otomatik algıla ve tüm ilgili modülleri paralel çalıştır")
def cmd_recon(
    target: str = typer.Option(..., "--target", "-t", help="Domain, URL, IP, E-posta, Kullanıcı adı veya Dosya"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    diff: bool = typer.Option(False, "--diff", help="Önceki Full Recon ile karşılaştır"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Webhook URL"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    session, rows = asyncio.run(run_full_target_recon(target))
    display_batch_summary(session, rows)
    _finalize_scan(
        module_name=session.module,
        target=target,
        raw_data={"steps": rows, "outputs": session.raw_result},
        output=output,
        diff=diff,
        diff_out=diff_out,
        webhook=webhook,
        export=export,
        precomputed_session=session,
    )


@app.command(name="batch", help="Dosyadan çoklu hedef (--targets-file) okuyup paralel tarama ve tek korelasyon grafiği üret")
def cmd_batch(
    targets_file: Path = typer.Option(..., "--targets-file", "-f", help="Satır başına bir hedef içeren .txt dosyası"),
    module: str = typer.Option("auto", "--module", "-m", help="auto | subdomains | rdap | ip | email | username | web_recon | phone"),
    concurrency: int = typer.Option(4, "--concurrency", "-c", help="Eşzamanlı hedef sayısı"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    try:
        targets = load_targets_file(targets_file)
    except Exception as exc:
        console.print(f"[red]Hedef dosyası okunamadı: {exc}[/]")
        raise typer.Exit(1)

    if not targets:
        console.print("[yellow]Dosyada geçerli hedef bulunamadı.[/yellow]")
        raise typer.Exit(1)

    session, rows = asyncio.run(
        run_batch_scan(targets, module=module, concurrency=concurrency, show_progress=not RUNTIME_STATE["raw_json"])
    )
    display_batch_summary(session, rows)
    _finalize_scan(
        module_name=session.module,
        target=targets_file.name,
        raw_data={"targets": rows, "outputs": session.raw_result},
        output=output,
        export=export,
        precomputed_session=session,
    )


@app.command(name="pivot", help="Otomatik zincirleme (--pivot) çok-modüllü OSINT korelasyon taraması")
def cmd_pivot(
    module: str = typer.Option(..., "--module", "-m", help="Başlangıç modülü: username | email | subdomains | ip | web_recon | exif"),
    target: str = typer.Option(..., "--target", "-t", help="Başlangıç hedefi"),
    max_depth: int = typer.Option(PIVOT_MAX_DEPTH, "--max-depth", help="Maksimum pivot derinliği (1-4)"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
    cache_ttl: Optional[int] = typer.Option(None, "--cache-ttl", help="Önbellek TTL süresi (saniye)"),
) -> None:
    _apply_runtime_cache(no_cache, cache_ttl)
    print_banner()
    res = asyncio.run(run_pivot_pipeline(module, target, max_depth=max_depth))
    display_pivot_summary(res)
    _finalize_scan(
        module_name=res.session.module,
        target=target,
        raw_data=res.to_dict(),
        output=output,
        export=export,
        precomputed_session=res.session,
    )


@app.command(name="web", help="DIOSINT Studio yerel karanlık-tema Web Dashboard sunucusunu başlat (FastAPI)")
def cmd_web(
    host: str = typer.Option(STUDIO_HOST, "--host", help="Dinlenecek adres (varsayılan: 127.0.0.1)"),
    port: int = typer.Option(STUDIO_PORT, "--port", "-p", help="Port numarası (doluysa otomatik boş port seçilir)"),
) -> None:
    print_banner()
    from web.studio_app import find_available_port, run_studio

    actual_port = find_available_port(host, port)
    port_note = f" [yellow]({port} dolu olduğu için otomatik seçildi)[/yellow]" if actual_port != port else ""
    console.print(
        Panel(
            f"[bold green]DIOSINT Studio v{VERSION} başlatılıyor![/bold green]\n"
            f"[bold cyan]Adres:[/] http://{host}:{actual_port}{port_note}\n"
            "[dim]Durdurmak için Ctrl+C tuşlarına basın.[/dim]",
            title="DIOSINT Studio Web Dashboard",
            border_style="#d946ef",
        )
    )
    run_studio(host=host, port=actual_port, auto_fallback=False)


@app.command(name="demo", help="Tek komutluk 100% çevrimdışı demo (geçmiş, grafik, --diff, Evidence Ledger, STIX/MISP/GraphML)")
def cmd_demo(
    no_files: bool = typer.Option(False, "--no-files", help="reports/ altına örnek dosya yazmadan yalnızca SQLite ve ekranda göster"),
) -> None:
    print_banner()
    from core.demo_engine import run_offline_demo

    res = run_offline_demo(export_files=not no_files, display=not RUNTIME_STATE["raw_json"])
    _emit_raw_json(res)


@app.command(name="case", help="Cyber Security Mode: Bildiğiniz tüm bilgileri sırayla girin (bilinmeyenleri Enter ile geçin) ve korelasyon kurun")
def cmd_case(
    max_depth: int = typer.Option(1, "--max-depth", help="Vaka içi otomatik pivot derinliği (0-3)"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
    export: Optional[str] = typer.Option("stix,misp,graphml", "--export", "-e", help="stix | misp | graphml"),
    no_cache: bool = typer.Option(False, "--no-cache", help="Önbelleği devre dışı bırak"),
) -> None:
    _apply_runtime_cache(no_cache, None)
    print_banner()
    from core.case_wizard import collect_case_seeds_interactive, display_case_dossier, run_cyber_case
    from utils.i18n import t

    seeds = collect_case_seeds_interactive()
    if not seeds.has_any_seed():
        console.print(f"[yellow]{t('case_no_input')}[/yellow]")
        raise typer.Exit(0)

    session, meta = asyncio.run(run_cyber_case(seeds, max_pivot_depth=max_depth))
    display_case_dossier(session, meta)
    _finalize_scan(
        module_name=session.module,
        target=session.target,
        raw_data=session.raw_result,
        output=output,
        export=export,
        precomputed_session=session,
    )


@app.command(name="anon", help="Fail-Closed Anonim Mod (Tor socks5h://) durumunu ve ağ katmanı OPSEC denetimini göster")
def cmd_anon(
    verify_exit: bool = typer.Option(False, "--verify-exit", help="Tor çıkış IP adresini check.torproject.org üzerinden doğrula"),
) -> None:
    print_banner()
    from utils.opsec import check_tor_proxy_ready, opsec

    tor_ok, tor_msg = check_tor_proxy_ready()
    info = opsec.status_dict()
    info["tor_service_check"] = {"ok": tor_ok, "message": tor_msg}

    if verify_exit and tor_ok:
        from utils.http_client import http_client
        opsec.enable(verify_tor=True, ephemeral=True)
        res = asyncio.run(http_client.get("https://check.torproject.org/api/ip", module="default", timeout=12.0))
        info["tor_exit_check"] = res.safe_json({"raw": res.text[:200]}) if res.ok else {"error": res.error}

    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(info)
        return

    console.print(
        Panel(
            f"[bold cyan]Anonim Mod Durumu:[/] {opsec.status_label()}\n"
            f"[bold cyan]Tor SOCKS5h (127.0.0.1:9050):[/] {'[green]' + tor_msg + '[/green]' if tor_ok else '[red]' + tor_msg + '[/red]'}\n"
            f"[bold cyan]Fail-Closed Koruması:[/] Aktif (Tor kapalıysa gerçek IP ASLA sızdırılmaz)\n"
            f"[bold cyan]DNS & Aktif Tarama Koruması:[/] Yerel ISS DNS ve doğrudan TCP soketleri kilitlenir\n\n"
            f"[dim]{info['mac_layer_note']}[/dim]\n\n"
            "[bold white]Kullanım:[/] [cyan]python main.py --anon subdomains -t example.com[/cyan]",
            title="DIOSINT OPSEC / Anonim Mod Denetimi",
            border_style="yellow" if not tor_ok else "green",
        )
    )


@app.command(name="doctor", help="Sistem sağlığı, bağımlılıklar, SQLite/Cache, YAML kuralları ve API/Tor teşhisi")
def cmd_doctor() -> None:
    print_banner()
    report = run_doctor()
    display_doctor_report(report)
    _emit_raw_json(report)


@app.command(name="map", help="Toplanan JSON raporlarını veya scan_id'yi ağ haritasına dönüştür")
def cmd_map(
    input_files: list[Path] = typer.Argument(None, help="JSON rapor dosyaları"),
    scan_id: Optional[str] = typer.Option(None, "--scan-id", help="SQLite veritabanındaki belirli scan_id"),
    output_format: str = typer.Option("html", "--format", "-f", help="html | png | graphml | all | both"),
    name: str = typer.Option("network_map", "--name", "-n", help="Çıktı dosyası adı"),
) -> None:
    print_banner()
    from modules.network_mapper import (
        build_network,
        build_network_from_session,
        export_graphml_file,
        export_interactive_html,
        export_static_graph,
        print_graph_stats,
    )

    if scan_id:
        session = db.get_scan(scan_id)
        if session is None:
            console.print(f"[red]Tarama oturumu bulunamadı: {scan_id}[/]")
            raise typer.Exit(1)
        G = build_network_from_session(session)
    else:
        all_data: list[dict[str, Any]] = []
        for path in input_files or []:
            if not path.exists():
                console.print(f"[red]Dosya bulunamadı: {path}[/]")
                continue
            report = load_report(path)
            results = report.get("results", [])
            all_data.extend(results if isinstance(results, list) else [results])
        if not all_data:
            console.print("[red]İşlenecek veri bulunamadı. JSON dosya yolu veya --scan-id verin.[/]")
            raise typer.Exit(1)
        G = build_network(all_data)

    print_graph_stats(G)
    if output_format in ("html", "both", "all"):
        export_interactive_html(G, name)
    if output_format in ("png", "both", "all"):
        export_static_graph(G, name)
    if output_format in ("graphml", "all"):
        export_graphml_file(G, name)


@app.command(name="history", help="SQLite veritabanındaki tarama geçmişini listele")
def cmd_history(
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Hedefe göre filtrele"),
    module: Optional[str] = typer.Option(None, "--module", "-m", help="Modüle göre filtrele"),
    limit: int = typer.Option(20, "--limit", "-l", help="Gösterilecek kayıt sayısı"),
) -> None:
    print_banner()
    scans = db.list_scans(target=target, module=module, limit=limit)
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(scans)
        return
    if not scans:
        console.print("[yellow]Kayıtlı tarama oturumu bulunamadı.[/yellow]\n")
        return

    table = Table(title=f"DIOSINT Tarama Geçmişi ({len(scans)} kayıt)", border_style="#d946ef")
    table.add_column("Scan ID", style="bold cyan")
    table.add_column("Modül", style="magenta")
    table.add_column("Hedef", style="white")
    table.add_column("Zaman (UTC)", style="dim")
    table.add_column("Varlık/Bulgu/Kenar", justify="center", style="green")

    for s in scans:
        table.add_row(
            s["scan_id"],
            s["module"],
            s["target"],
            str(s["timestamp"])[:19],
            f"{s['entity_count']} / {s['finding_count']} / {s['edge_count']}",
        )
    console.print(table)


@app.command(name="diff", help="İki tarama oturumu (scan_id) arasındaki değişiklikleri karşılaştır")
def cmd_diff(
    baseline: Optional[str] = typer.Option(None, "--baseline", "-b", help="Önceki scan_id"),
    current: Optional[str] = typer.Option(None, "--current", "-c", help="Güncel scan_id"),
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Hedefin son iki taramasını otomatik karşılaştır"),
    module: Optional[str] = typer.Option(None, "--module", "-m", help="Modül filtresi"),
    diff_out: bool = typer.Option(False, "--diff-out", help="Bağımsız diff JSON/HTML raporu kaydet"),
    webhook: Optional[str] = typer.Option(None, "--webhook", help="Değişiklik varsa webhook bildirimi gönder"),
) -> None:
    print_banner()
    if baseline and current:
        s_base = db.get_scan(baseline)
        s_curr = db.get_scan(current)
    elif target:
        scans = db.list_scans(target=target, module=module, limit=2)
        if len(scans) < 2:
            console.print(f"[yellow]'{target}' için karşılaştırılacak en az 2 tarama oturumu gereklidir.[/yellow]")
            raise typer.Exit(1)
        s_curr = db.get_scan(scans[0]["scan_id"])
        s_base = db.get_scan(scans[1]["scan_id"])
    else:
        console.print("[red]--baseline ve --current veya --target belirtilmelidir.[/red]")
        raise typer.Exit(2)

    if not s_base or not s_curr:
        console.print("[red]Belirtilen scan_id veritabanında bulunamadı.[/red]")
        raise typer.Exit(1)

    report = compare_scans(s_base, s_curr)
    display_diff_report(report)
    if diff_out:
        paths = save_diff_report(report)
        console.print(f"[bold green]Diff raporu kaydedildi:[/] {paths['html']} & {paths['json']}")
    if webhook and report.has_changes:
        asyncio.run(notify_diff_changes(report, webhook_url=webhook))
    _emit_raw_json(report.to_dict())


@app.command(name="export", help="Kayıtlı bir scan_id oturumunu STIX 2.1, MISP veya GraphML formatında dışa aktar")
def cmd_export(
    scan_id: str = typer.Option(..., "--scan-id", "-s", help="Dışa aktarılacak tarama kimliği"),
    fmt: str = typer.Option("stix,misp,graphml", "--format", "-f", help="stix | misp | graphml (virgülle)"),
) -> None:
    print_banner()
    session = db.get_scan(scan_id)
    if session is None:
        console.print(f"[red]Tarama bulunamadı: {scan_id}[/]")
        raise typer.Exit(1)
    exported = export_session(session, _parse_export_formats(fmt))
    for fmt_name, path in exported.items():
        console.print(f"[bold green]Dışa aktarıldı ({fmt_name.upper()}):[/] {path}")
    _emit_raw_json({k: str(v) for k, v in exported.items()})


@app.command(name="plugins", help="YAML kurallarını ve dinamik eklentileri listele veya eklenti çalıştır")
def cmd_plugins(
    run_name: Optional[str] = typer.Option(None, "--run", "-r", help="Çalıştırılacak eklenti adı"),
    target: Optional[str] = typer.Option(None, "--target", "-t", help="Eklenti hedefi"),
    output: str = typer.Option("json", "--output", "-o", help="json | csv | both | none"),
) -> None:
    print_banner()
    if run_name:
        if not target:
            console.print("[red]Eklenti çalıştırmak için --target gereklidir.[/red]")
            raise typer.Exit(2)
        try:
            res = asyncio.run(plugin_manager.run_plugin(run_name, target))
        except KeyError as exc:
            console.print(f"[red]{exc}[/red]")
            raise typer.Exit(1)
        console.print(Panel(str(res), title=f"Eklenti Çıktısı: {run_name}", border_style="cyan"))
        _finalize_scan(module_name=f"plugin:{run_name}", target=target, raw_data=res, output=output)
        return

    info = plugin_manager.summary()
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(info)
        return

    console.print(
        Panel(
            f"[bold cyan]Kural Dizini:[/] {info['rules_dir']}\n"
            f"[bold cyan]Platform Kuralları (YAML):[/] {info['platforms_count']}\n"
            f"[bold cyan]Teknoloji İmzaları (YAML):[/] {info['tech_signatures_count']}\n"
            f"[bold cyan]CNAME Takeover Parmak İzleri:[/] {info['takeover_fingerprints_count']}\n"
            f"[bold cyan]Eklenti Dizini:[/] {info['plugins_dir']}",
            title="DIOSINT Kural & Eklenti Mimarisi",
            border_style="#d946ef",
        )
    )
    if info["plugins"]:
        tbl = Table(title="Keşfedilen Dinamik Eklentiler", border_style="cyan")
        tbl.add_column("Ad", style="bold green")
        tbl.add_column("Sürüm", style="dim")
        tbl.add_column("Hedef Tipi", style="magenta")
        tbl.add_column("Açıklama", style="white")
        for p in info["plugins"]:
            tbl.add_row(p["name"], p["version"], p["target_type"], p["description"])
        console.print(tbl)


@app.command(name="cache", help="Yerel TTL yanıt önbelleğini incele veya temizle")
def cmd_cache(
    clear: bool = typer.Option(False, "--clear", help="Tüm önbelleği temizle"),
    purge: bool = typer.Option(False, "--purge", help="Yalnızca süresi dolmuş kayıtları temizle"),
) -> None:
    print_banner()
    if clear:
        removed = response_cache.clear()
        console.print(f"[green]{removed} önbellek kaydı temizlendi.[/green]")
    elif purge:
        removed = response_cache.purge_expired()
        console.print(f"[green]{removed} süresi dolmuş önbellek kaydı silindi.[/green]")
    stats = response_cache.stats()
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(stats)
        return
    console.print(
        Panel(
            f"[bold cyan]Önbellek DB:[/] {stats['db_path']}\n"
            f"[bold cyan]Durum:[/] {'Aktif' if stats['enabled'] else 'Kapalı'} (Varsayılan TTL: {stats['default_ttl_seconds']}s)\n"
            f"[bold cyan]Aktif / Süresi Dolmuş Kayıt:[/] {stats['active_entries']} / {stats['expired_entries']}\n"
            f"[bold cyan]Boyut:[/] {stats['size_kb']} KB",
            title="TTL Önbellek İstatistikleri",
            border_style="cyan",
        )
    )


@app.command(name="clean", help="Rapor klasörünü temizle")
def cmd_clean(
    confirm: bool = typer.Option(False, "--yes", "-y", help="Onaysız temizle"),
) -> None:
    files = [f for f in REPORTS_DIR.glob("*") if f.name != ".gitkeep" and f.is_file()]
    if not files:
        console.print("[dim]Temizlenecek rapor yok.[/]")
        return
    if not confirm:
        answer = typer.confirm(f"{len(files)} rapor dosyası silinecek. Emin misiniz?")
        if not answer:
            raise typer.Abort()
    for f in files:
        f.unlink()
    console.print(f"[green]{len(files)} rapor dosyası silindi.[/]")


@app.command(name="waf", help="Pasif WAF & CDN parmak izi tespiti (WAFW00F-tarzı)")
def cmd_waf(
    target: str = typer.Argument(..., help="Hedef domain veya URL (örn. example.com)"),
    save: bool = typer.Option(True, "--save/--no-save", help="SQLite veritabanına kaydet"),
) -> None:
    print_banner()
    from modules.waf_detector import detect_waf

    res = asyncio.run(detect_waf(target, display=not RUNTIME_STATE["raw_json"]))
    if save:
        db.save_scan(build_scan_session("waf", target, res))
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(res)


@app.command(name="tech", help="Pasif teknoloji yığını & CMS tespiti (Wappalyzer-lite)")
def cmd_tech(
    target: str = typer.Argument(..., help="Hedef domain veya URL"),
    save: bool = typer.Option(True, "--save/--no-save", help="SQLite veritabanına kaydet"),
) -> None:
    print_banner()
    from modules.tech_fingerprint import detect_tech_stack

    res = asyncio.run(detect_tech_stack(target, display=not RUNTIME_STATE["raw_json"]))
    if save:
        db.save_scan(build_scan_session("tech", target, res))
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(res)


@app.command(name="takeover", help="Pasif Subdomain Takeover risk denetleyici (CNAME + bulut parmak izi)")
def cmd_takeover(
    target: str = typer.Argument(..., help="Kontrol edilecek subdomain (örn. blog.example.com)"),
    save: bool = typer.Option(True, "--save/--no-save", help="SQLite veritabanına kaydet"),
) -> None:
    print_banner()
    from modules.takeover_check import check_subdomain_takeover

    res = asyncio.run(check_subdomain_takeover(target, display=not RUNTIME_STATE["raw_json"]))
    if save:
        db.save_scan(build_scan_session("takeover", target, res))
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(res)


@app.command(name="cve", help="Pasif CVE & CISA KEV zafiyet istihbaratı (banner, ürün/sürüm veya CVE ID)")
def cmd_cve(
    query: str = typer.Argument(..., help="CVE ID veya ürün/sürüm (örn. CVE-2021-44228, nginx/1.18.0)"),
    limit: int = typer.Option(10, "--limit", "-l", help="Maksimum CVE sayısı"),
    save: bool = typer.Option(True, "--save/--no-save", help="SQLite veritabanına kaydet"),
) -> None:
    print_banner()
    from modules.cve_intel import lookup_cve_intel

    res = asyncio.run(lookup_cve_intel(query, limit=limit, display=not RUNTIME_STATE["raw_json"]))
    if save:
        db.save_scan(build_scan_session("cve", query, res))
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(res)


@app.command(name="asn", help="Pasif ASN / BGP prefix ve Reverse IP haritalama")
def cmd_asn(
    target: str = typer.Argument(..., help="IP adresi veya ASN numarası (örn. 1.1.1.1 veya AS13335)"),
    save: bool = typer.Option(True, "--save/--no-save", help="SQLite veritabanına kaydet"),
) -> None:
    print_banner()
    from modules.asn_bgp import lookup_asn_bgp

    res = asyncio.run(lookup_asn_bgp(target, display=not RUNTIME_STATE["raw_json"]))
    if save:
        db.save_scan(build_scan_session("asn", target, res))
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(res)


@app.command(name="dfir", help="Yerel dosya adli analizi (hash, magic bytes, entropi, gömülü IOC, opsiyonel MalwareBazaar)")
def cmd_dfir(
    file_path: Path = typer.Argument(..., help="Analiz edilecek yerel dosya yolu"),
    hash_intel: bool = typer.Option(False, "--hash-intel", help="SHA-256 hash'ini MalwareBazaar API'de sorgula"),
    save: bool = typer.Option(True, "--save/--no-save", help="SQLite veritabanına kaydet"),
) -> None:
    print_banner()
    from modules.file_forensics import analyze_file_forensics

    res = asyncio.run(
        analyze_file_forensics(file_path, check_hash_intel=hash_intel, display=not RUNTIME_STATE["raw_json"])
    )
    if save and res.get("exists"):
        db.save_scan(build_scan_session("file_forensics", str(file_path), res))
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(res)


@app.command(name="token", help="Çevrimdışı JWT token veya HTTP Set-Cookie güvenlik denetçisi")
def cmd_token(
    raw_input: str = typer.Argument(..., help="JWT token (header.payload.sig) veya Set-Cookie başlığı"),
    save: bool = typer.Option(False, "--save/--no-save", help="SQLite veritabanına kaydet (varsayılan kapalı)"),
) -> None:
    print_banner()
    from modules.token_audit import audit_token_or_cookie

    res = audit_token_or_cookie(raw_input, display=not RUNTIME_STATE["raw_json"])
    if save and res.get("valid_format"):
        db.save_scan(build_scan_session("token", res.get("type", "token"), res))
    if RUNTIME_STATE["raw_json"]:
        _emit_raw_json(res)


if __name__ == "__main__":
    try:
        app()
    except KeyboardInterrupt:
        console.print("\n[yellow]İşlem kullanıcı tarafından iptal edildi.[/yellow]")
        raise SystemExit(130)
