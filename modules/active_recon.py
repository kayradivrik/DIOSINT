"""
modules/active_recon.py — Yetkili Aktif Keşif Modülü (Authorized Active Recon)
==============================================================================
UYARI: Bu modül hedef sisteme DOĞRUDAN ağ/HTTP/TCP paketleri gönderir.
Yalnızca mülkiyeti size ait veya yazılı/resmi tarama iznine sahip olduğunuz
sistemlerde `authorized=True` açık onayı ile çalıştırılmalıdır.
Exploit, kaba kuvvet (brute-force) veya DoS içermez.

Yetenekler:
- Live HTTP/HTTPS Probing (durum kodu, yönlendirme, başlık, Server/WAF, gecikme, favicon MD5)
- Hız sınırlı yaygın TCP port & pasif servis banner kontrolü
- Canlı DNS çözümleme & Wildcard DNS (*.domain) eleme
- Derin TLS sertifika & SAN (Subject Alternative Names) incelemesi
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import socket
import ssl
import time
import uuid
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

from rich.panel import Panel
from rich.table import Table

from config import console
from core.confidence import confidence_badge, evaluate_confidence
from utils.http_client import ResilientHTTPClient, http_client
from utils.logger import logger
from utils.validators import is_valid_ip, sanitize_domain

# Güvenli, temel servis portları (saldırı/tarama fırtınası oluşturmaz)
DEFAULT_SAFE_PORTS: tuple[int, ...] = (
    21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 5432, 6379, 8000, 8080, 8443
)

SERVICE_NAMES: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "SMTP-Sub",
    993: "IMAPS",
    995: "POP3S",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
}

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class AuthorizationRequiredError(PermissionError):
    """Aktif tarama yetki onayı verilmeden çağrıldığında fırlatılır."""


def print_active_warning(target: str) -> None:
    """Aktif tarama öncesi açık yasal & teknik uyarı kutusu basar."""
    console.print(
        Panel(
            "[bold red]DİKKAT — AKTİF TARAMA MODU (DOĞRUDAN TRAFİK GÖNDERİLİR)[/bold red]\n\n"
            f"Hedef: [bold white]{target}[/bold white]\n"
            "Bu modül hedef sunucuya doğrudan HTTP/HTTPS, TLS ve TCP bağlantı istekleri gönderir.\n"
            "• İstekler hedef sunucu / WAF / IDS loglarında görünür.\n"
            "• Yalnızca kendi sistemlerinizde veya yazılı tarama izniniz olan hedeflerde kullanın.\n"
            "• Tüm aktif taramalar yerel denetim izine (logs/diosint.log) kaydedilir.",
            title="YETKİLİ AKTİF KEŞİF UYARISI",
            border_style="bold red",
        )
    )


async def detect_wildcard_dns(domain: str, timeout: float = 5.0) -> dict[str, Any]:
    """Rastgele olmayan bir alt alan adıyla wildcard (*.domain) DNS yapılandırmasını test eder."""
    probe_host = f"diosint-wc-{uuid.uuid4().hex[:10]}.{domain}"
    loop = asyncio.get_running_loop()
    try:
        info = await asyncio.wait_for(
            loop.run_in_executor(None, lambda: socket.getaddrinfo(probe_host, None)),
            timeout=timeout,
        )
        ips = sorted({item[4][0] for item in info})
        return {"wildcard_detected": bool(ips), "wildcard_ips": ips, "probe_host": probe_host}
    except Exception:
        return {"wildcard_detected": False, "wildcard_ips": [], "probe_host": probe_host}


async def probe_http_host(
    host_or_url: str,
    *,
    client: ResilientHTTPClient = http_client,
    timeout: float = 7.0,
) -> dict[str, Any]:
    """Tek bir host için canlı HTTP/HTTPS probing (status, title, server, latency, favicon MD5) yapar."""
    raw = host_or_url.strip()
    candidates = [raw] if raw.startswith(("http://", "https://")) else [f"https://{raw}", f"http://{raw}"]

    for url in candidates:
        t0 = time.monotonic()
        res = await client.get(
            url,
            module="web_recon",
            timeout=timeout,
            follow_redirects=True,
            use_cache=False,
        )
        latency_ms = round((time.monotonic() - t0) * 1000, 1)
        if res.status_code is not None:
            m = TITLE_RE.search(res.text or "")
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:140] if m else ""
            lower_h = {k.lower(): v for k, v in res.headers.items()}

            # Favicon hash (pasif tek istek)
            favicon_md5: Optional[str] = None
            try:
                fav_res = await client.get(
                    urljoin(res.url, "/favicon.ico"),
                    module="web_recon",
                    timeout=3.0,
                    use_cache=False,
                )
                if fav_res.status_code == 200 and fav_res.text:
                    favicon_md5 = hashlib.md5(fav_res.text.encode("utf-8", errors="ignore")).hexdigest()
            except Exception:
                pass

            return {
                "host": host_or_url,
                "url": url,
                "final_url": res.url,
                "alive": True,
                "status_code": res.status_code,
                "title": title,
                "server": lower_h.get("server", ""),
                "powered_by": lower_h.get("x-powered-by", ""),
                "content_length": len(res.text or ""),
                "latency_ms": latency_ms,
                "favicon_md5": favicon_md5,
                "confidence": evaluate_confidence(
                    "api_verified", reason=f"Canlı HTTP {res.status_code} yanıtı ({latency_ms} ms)"
                ).to_dict(),
            }

    return {
        "host": host_or_url,
        "alive": False,
        "status_code": None,
        "error": "HTTP/HTTPS yanıtı alınamadı",
        "confidence": evaluate_confidence("http_status_only", score_override=0.20, reason="Host yanıt vermedi").to_dict(),
    }


async def _scan_single_port(
    host: str,
    port: int,
    *,
    sem: asyncio.Semaphore,
    timeout: float = 1.8,
) -> Optional[dict[str, Any]]:
    """Tek bir TCP portunu güvenli zaman aşımıyla kontrol eder ve varsa pasif banner okur."""
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        except Exception:
            return None

        banner = ""
        try:
            # Yalnızca servisin kendi gönderdiği pasif karşılama banner'ını oku (SSH, FTP, SMTP vb.)
            if port in (21, 22, 25, 110, 143, 587):
                raw = await asyncio.wait_for(reader.read(256), timeout=1.0)
                banner = raw.decode("utf-8", errors="replace").strip().splitlines()[0][:120] if raw else ""
        except Exception:
            banner = ""
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        return {
            "port": port,
            "service": SERVICE_NAMES.get(port, "unknown"),
            "state": "open",
            "banner": banner,
            "confidence": evaluate_confidence(
                "api_verified", reason=f"TCP {port} üçlü el sıkışma (handshake) doğrulandı"
            ).to_dict(),
        }


async def scan_tcp_ports(
    host: str,
    ports: Optional[list[int]] = None,
    *,
    concurrency: int = 10,
    timeout: float = 1.8,
) -> list[dict[str, Any]]:
    """Hız limitli ve zaman aşımlı yaygın TCP port kontrolü yapar."""
    port_list = sorted(set(p for p in (ports or list(DEFAULT_SAFE_PORTS)) if 1 <= int(p) <= 65535))[:64]
    sem = asyncio.Semaphore(max(1, min(int(concurrency), 20)))
    results = await asyncio.gather(*(_scan_single_port(host, p, sem=sem, timeout=timeout) for p in port_list))
    return [r for r in results if r is not None]


def inspect_tls_deep(hostname: str, port: int = 443) -> dict[str, Any]:
    """Hedef sunucunun TLS sürümü, şifreleme paketi ve tüm SAN kayıtlarını inceler."""
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
            sock.settimeout(5.0)
            sock.connect((hostname, port))
            cert = sock.getpeercert() or {}
            cipher = sock.cipher()
            sans = sorted({v for k, v in cert.get("subjectAltName", []) if k == "DNS"})
            issuer = dict(x[0] for x in cert.get("issuer", []))
            subject = dict(x[0] for x in cert.get("subject", []))
            return {
                "valid": True,
                "tls_version": sock.version(),
                "cipher": cipher[0] if cipher else "",
                "issuer": issuer.get("organizationName") or issuer.get("commonName", "Unknown"),
                "subject": subject.get("commonName", hostname),
                "not_before": cert.get("notBefore", ""),
                "not_after": cert.get("notAfter", ""),
                "sans": sans[:40],
                "sans_count": len(sans),
                "confidence": evaluate_confidence("ssl_peer_cert").to_dict(),
            }
    except Exception as exc:
        return {"valid": False, "error": str(exc)}


async def run_active_recon(
    target: str,
    *,
    authorized: bool = False,
    ports: Optional[list[int]] = None,
    probe_hosts: Optional[list[str]] = None,
    check_ports: bool = True,
    check_http: bool = True,
    check_tls: bool = True,
    client: ResilientHTTPClient = http_client,
    display: bool = True,
) -> dict[str, Any]:
    """
    Yetkili Aktif Keşif ana akışı.
    `authorized=True` açıkça geçilmeden KESİNLİKLE çalışmaz.
    """
    from utils.opsec import AnonymousModeError, opsec

    if opsec.anonymous_mode and opsec.block_active_recon:
        raise AnonymousModeError(
            "Anonim Mod aktifken doğrudan TCP/HTTP bağlantısı yapan Aktif Tarama güvenlik nedeniyle engellendi."
        )
    if not authorized:
        raise AuthorizationRequiredError(
            "Aktif tarama için açık yetki onayı gereklidir (authorized=True / --authorized)."
        )

    clean = target.strip()
    is_ip = is_valid_ip(clean)
    host = clean if is_ip else sanitize_domain(clean)
    logger.warning("AUTHORIZED ACTIVE RECON başlatıldı: target=%s host=%s", clean, host)

    # Canlı DNS + Wildcard kontrolü
    resolved_ips: list[str] = [host] if is_ip else []
    wildcard_info: dict[str, Any] = {"wildcard_detected": False, "wildcard_ips": []}
    if not is_ip:
        loop = asyncio.get_running_loop()
        try:
            info = await loop.run_in_executor(None, lambda: socket.getaddrinfo(host, None))
            resolved_ips = sorted({item[4][0] for item in info})
        except Exception:
            resolved_ips = []
        wildcard_info = await detect_wildcard_dns(host)

    # Paralel aktif denetimler (HTTP probing, TCP portlar, Derin TLS)
    http_targets = probe_hosts if probe_hosts else [clean if clean.startswith(("http://", "https://")) else host]
    http_targets = list(dict.fromkeys(http_targets))[:20]

    http_task = (
        asyncio.gather(*(probe_http_host(h, client=client) for h in http_targets))
        if check_http
        else asyncio.sleep(0, result=[])
    )
    port_host = resolved_ips[0] if resolved_ips else host
    ports_task = (
        scan_tcp_ports(port_host, ports=ports)
        if check_ports and port_host
        else asyncio.sleep(0, result=[])
    )
    tls_task = (
        asyncio.to_thread(inspect_tls_deep, host)
        if check_tls and not is_ip
        else asyncio.sleep(0, result={})
    )

    http_results, open_ports, tls_info = await asyncio.gather(http_task, ports_task, tls_task)

    result: dict[str, Any] = {
        "mode": "active_authorized",
        "target": clean,
        "host": host,
        "is_ip": is_ip,
        "resolved_ips": resolved_ips,
        "wildcard_dns": wildcard_info,
        "http_probes": list(http_results),
        "alive_http_count": sum(1 for r in http_results if r.get("alive")),
        "open_ports": open_ports,
        "open_ports_count": len(open_ports),
        "tls": tls_info,
        "confidence": evaluate_confidence(
            "api_verified", reason="Doğrudan yetkili aktif HTTP/TCP/TLS tarama doğrulaması"
        ).to_dict(),
    }

    if display:
        _display_active_results(result)
    return result


def _display_active_results(data: dict[str, Any]) -> None:
    host = data["host"]
    wc = data.get("wildcard_dns", {})
    summary_lines = [
        f"[bold]Hedef:[/] {host}  |  [bold]Çözümlenen IP'ler:[/] {', '.join(data.get('resolved_ips') or []) or 'Yok'}",
        f"[bold]Wildcard DNS:[/] {'[yellow]Tespit edildi[/yellow]' if wc.get('wildcard_detected') else '[green]Yok[/green]'}  |  "
        f"[bold]Açık Port:[/] {data.get('open_ports_count', 0)}  |  [bold]Canlı HTTP:[/] {data.get('alive_http_count', 0)}",
    ]
    tls = data.get("tls") or {}
    if tls.get("valid"):
        summary_lines.append(
            f"[bold]TLS:[/] {tls.get('tls_version')} ({tls.get('cipher')}) | Sağlayıcı: {tls.get('issuer')} | "
            f"SAN: {tls.get('sans_count', 0)} alan adı | Bitiş: {tls.get('not_after')}"
        )
    console.print(Panel("\n".join(summary_lines), title=f"Yetkili Aktif Keşif Özeti — {host}", border_style="cyan"))

    probes = data.get("http_probes") or []
    if probes:
        t_http = Table(title="Canlı HTTP/HTTPS Probing", border_style="green")
        t_http.add_column("Host / URL", style="cyan")
        t_http.add_column("Durum", width=10)
        t_http.add_column("Başlık", style="white")
        t_http.add_column("Server", style="dim")
        t_http.add_column("Gecikme", justify="right", width=10)
        for p in probes:
            st = f"[green]{p['status_code']}[/green]" if p.get("alive") else "[red]OFFLINE[/red]"
            t_http.add_row(
                str(p.get("final_url") or p.get("host")),
                st,
                str(p.get("title") or "—")[:48],
                str(p.get("server") or "—"),
                f"{p.get('latency_ms', '-')} ms" if p.get("alive") else "—",
            )
        console.print(t_http)

    ports = data.get("open_ports") or []
    if ports:
        t_ports = Table(title="Açık TCP Servis Portları", border_style="yellow")
        t_ports.add_column("Port", style="bold yellow", width=8)
        t_ports.add_column("Servis", style="cyan", width=14)
        t_ports.add_column("Banner", style="white")
        t_ports.add_column("Güven", width=16)
        for p in ports:
            t_ports.add_row(str(p["port"]), p["service"], p.get("banner") or "—", confidence_badge(p["confidence"]))
        console.print(t_ports)
    console.print()
