"""
modules/email_osint.py — E-posta Doğrulama, MX, HIBP ve Hesap Varlığı İstihbaratı
=================================================================================
- RFC 5322 doğrulama
- DoH üzerinden gerçek MX kayıt listesi kontrolü
- HaveIBeenPwned (HIBP) veri ihlali kontrolü
- 12 popüler serviste asenkron, kısmi hata toleranslı hesap varlığı tespiti
- Merkezi ResilientHTTPClient (TTL önbellek, backoff, Tor/proxy) ve ConfidenceScore
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import socket
from typing import Any

from rich.panel import Panel
from rich.table import Table

from config import DEFAULT_TIMEOUT, HIBP_API_KEY, console
from core.confidence import confidence_badge, evaluate_confidence
from utils.http_client import ResilientHTTPClient, http_client

EMAIL_REGEX = re.compile(r"^[\w._%+\-]+@[\w.\-]+\.[a-zA-Z]{2,}$")
HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{account}"


def validate_email_format(email: str) -> bool:
    return bool(EMAIL_REGEX.match(email.strip()))


async def get_mx_records(domain: str, client: ResilientHTTPClient = http_client) -> list[str]:
    """Google DoH üzerinden alan adının MX kayıt listesini pasif olarak getirir."""
    res = await client.get(
        "https://dns.google/resolve",
        params={"name": domain, "type": "MX"},
        module="email",
        timeout=6.0,
    )
    if res.ok:
        try:
            answers = (res.json() or {}).get("Answer", []) or []
            mx_list = [str(a.get("data", "")).split()[-1].rstrip(".") for a in answers if a.get("data")]
            if mx_list:
                return list(dict.fromkeys(mx_list))
        except Exception:
            pass
    return []


async def check_mx_record(domain: str, client: ResilientHTTPClient = http_client) -> bool:
    """MX kaydı veya DNS çözümlemesi varlığını doğrular."""
    mx_list = await get_mx_records(domain, client=client)
    if mx_list:
        return True
    try:
        loop = asyncio.get_running_loop()
        result = await asyncio.wait_for(
            loop.run_in_executor(None, socket.getaddrinfo, domain, None),
            timeout=5.0,
        )
        return bool(result)
    except Exception:
        return False


async def check_hibp(email: str, client: ResilientHTTPClient = http_client) -> list[dict[str, Any]]:
    if not HIBP_API_KEY:
        return [{"warning": "HIBP API key not set in .env"}]

    headers = {"hibp-api-key": HIBP_API_KEY}
    url = HIBP_URL.format(account=email)
    res = await client.get(url, headers=headers, module="email", timeout=DEFAULT_TIMEOUT)
    if res.status_code == 200:
        try:
            data = res.json()
            return data if isinstance(data, list) else []
        except Exception as exc:
            return [{"error": str(exc)}]
    if res.status_code == 404:
        return []
    return [{"error": res.error or f"HTTP {res.status_code}"}]


async def check_registered_services(
    email: str,
    client: ResilientHTTPClient = http_client,
) -> dict[str, dict[str, Any]]:
    """Popüler servislerde e-posta / türetilmiş hesap varlığını kısmi hata toleranslı denetler."""
    clean_email = email.strip().lower()
    username = clean_email.split("@")[0]

    async def _check_spotify() -> dict[str, Any]:
        res = await client.get(
            f"https://spclient.wg.spotify.com/signup/public/v1/account?validate=1&email={clean_email}",
            module="email",
            timeout=6.0,
        )
        if res.ok:
            try:
                data = res.json() or {}
                registered = data.get("status") == 20 or "already registered" in str(data)
                return {
                    "registered": registered,
                    "details": "Hesap mevcut" if registered else "Kayıt bulunamadı",
                    "confidence": evaluate_confidence("api_verified" if registered else "http_status_only").to_dict(),
                }
            except Exception:
                pass
        return {"registered": False, "details": "Kontrol edilemedi", "confidence": evaluate_confidence("http_status_only").to_dict()}

    async def _check_microsoft() -> dict[str, Any]:
        res = await client.post(
            "https://login.microsoftonline.com/common/GetCredentialType",
            json_body={"username": clean_email, "isOtherIdpSupported": True},
            module="email",
            timeout=6.0,
        )
        if res.status_code == 200:
            try:
                status = (res.json() or {}).get("IfExistsResult")
                if status in (0, 5, 6):
                    desc = "Kurumsal/Yönetilen hesap" if status == 5 else "Bireysel Microsoft hesabı"
                    return {
                        "registered": True,
                        "details": desc,
                        "confidence": evaluate_confidence("api_verified").to_dict(),
                    }
                return {"registered": False, "details": "Kayıt bulunamadı", "confidence": evaluate_confidence("api_verified").to_dict()}
            except Exception:
                pass
        return {"registered": False, "details": "Kontrol edilemedi", "confidence": evaluate_confidence("http_status_only").to_dict()}

    async def _check_github() -> dict[str, Any]:
        r_c = await client.get(
            f"https://api.github.com/search/commits?q=author-email:{clean_email}",
            headers={"Accept": "application/vnd.github.cloak-preview"},
            module="email",
            timeout=6.0,
        )
        if r_c.status_code == 200:
            try:
                data = r_c.json() or {}
                cnt = data.get("total_count", 0)
                if cnt > 0:
                    author_name = data["items"][0]["commit"]["author"]["name"]
                    return {
                        "registered": True,
                        "details": f"{cnt} açık commit bulundu (Yazar: {author_name})",
                        "confidence": evaluate_confidence("api_verified").to_dict(),
                    }
            except Exception:
                pass

        r_u = await client.get(
            f"https://api.github.com/search/users?q={clean_email}+in:email",
            module="email",
            timeout=6.0,
        )
        if r_u.status_code == 200:
            try:
                data = r_u.json() or {}
                if data.get("total_count", 0) > 0:
                    login = data["items"][0].get("login", "")
                    return {
                        "registered": True,
                        "details": f"GitHub profili: @{login}",
                        "confidence": evaluate_confidence("api_verified").to_dict(),
                    }
            except Exception:
                pass
        return {"registered": False, "details": "Açık profil/commit yok", "confidence": evaluate_confidence("api_verified").to_dict()}

    async def _check_gitlab() -> dict[str, Any]:
        res = await client.get(f"https://gitlab.com/api/v4/avatar?email={clean_email}", module="email", timeout=6.0)
        if res.status_code == 200:
            try:
                if (res.json() or {}).get("avatar_url"):
                    return {
                        "registered": True,
                        "details": "GitLab avatar kaydı mevcut",
                        "confidence": evaluate_confidence("api_verified").to_dict(),
                    }
            except Exception:
                pass
        return {"registered": False, "details": "GitLab kaydı yok", "confidence": evaluate_confidence("api_verified").to_dict()}

    async def _check_gravatar() -> dict[str, Any]:
        md5_hash = hashlib.md5(clean_email.encode()).hexdigest()
        res = await client.get(f"https://gravatar.com/avatar/{md5_hash}?d=404", module="email", timeout=6.0)
        has_avatar = res.status_code == 200
        return {
            "registered": has_avatar,
            "details": f"Avatar/Profil mevcut (MD5: {md5_hash[:8]}...)" if has_avatar else "Kayıt bulunamadı",
            "confidence": evaluate_confidence("api_verified" if has_avatar else "http_status_only").to_dict(),
        }

    async def _check_duolingo() -> dict[str, Any]:
        res = await client.get(f"https://www.duolingo.com/2017-06-30/users?email={clean_email}", module="email", timeout=6.0)
        if res.status_code == 200:
            try:
                users = (res.json() or {}).get("users", [])
                if users:
                    uname = users[0].get("username", "bilinmiyor")
                    return {
                        "registered": True,
                        "details": f"Kullanıcı adı: @{uname}",
                        "confidence": evaluate_confidence("api_verified").to_dict(),
                    }
            except Exception:
                pass
        return {"registered": False, "details": "Kayıt bulunamadı", "confidence": evaluate_confidence("http_status_only").to_dict()}

    async def _check_proton() -> dict[str, Any]:
        res = await client.get(f"https://api.protonmail.ch/pks/lookup?op=get&search={clean_email}", module="email", timeout=6.0)
        if res.status_code == 200 and "BEGIN PGP PUBLIC KEY" in res.text:
            return {
                "registered": True,
                "details": "ProtonMail PGP Anahtarı aktif",
                "confidence": evaluate_confidence("api_verified").to_dict(),
            }
        return {"registered": False, "details": "Proton PGP kaydı yok", "confidence": evaluate_confidence("api_verified").to_dict()}

    async def _check_chess() -> dict[str, Any]:
        res = await client.get(f"https://api.chess.com/pub/player/{username}", module="email", timeout=6.0)
        if res.status_code == 200:
            try:
                p_name = (res.json() or {}).get("username", username)
                return {
                    "registered": True,
                    "details": f"Oyuncu profili (nick türetimi): @{p_name}",
                    "confidence": evaluate_confidence("email_derived").to_dict(),
                }
            except Exception:
                pass
        return {"registered": False, "details": "Kayıt bulunamadı", "confidence": evaluate_confidence("email_derived").to_dict()}

    async def _check_docker() -> dict[str, Any]:
        res = await client.get(f"https://hub.docker.com/v2/users/{username}", module="email", timeout=6.0)
        if res.status_code == 200:
            return {
                "registered": True,
                "details": f"Geliştirici profili (nick türetimi): @{username}",
                "confidence": evaluate_confidence("email_derived").to_dict(),
            }
        return {"registered": False, "details": "Kayıt bulunamadı", "confidence": evaluate_confidence("email_derived").to_dict()}

    async def _check_archive() -> dict[str, Any]:
        res = await client.get(
            f"https://archive.org/advancedsearch.php?q=uploader%3A%22{clean_email}%22&output=json",
            module="email",
            timeout=6.0,
        )
        if res.status_code == 200:
            try:
                num_found = (res.json() or {}).get("response", {}).get("numFound", 0)
                if num_found > 0:
                    return {
                        "registered": True,
                        "details": f"{num_found} adet arşiv/yükleme bulundu",
                        "confidence": evaluate_confidence("api_verified").to_dict(),
                    }
            except Exception:
                pass
        return {"registered": False, "details": "Arşiv kaydı yok", "confidence": evaluate_confidence("api_verified").to_dict()}

    async def _check_steam() -> dict[str, Any]:
        res = await client.get(f"https://steamcommunity.com/id/{username}", module="email", timeout=6.0)
        if res.status_code == 200 and "actual_persona_name" in res.text:
            m = re.search(r'actual_persona_name">([^<]+)<', res.text)
            persona = m.group(1).strip() if m else username
            return {
                "registered": True,
                "details": f"Oyuncu profili (nick türetimi): {persona}",
                "confidence": evaluate_confidence("email_derived").to_dict(),
            }
        return {"registered": False, "details": "Kayıt bulunamadı", "confidence": evaluate_confidence("email_derived").to_dict()}

    async def _check_telegram() -> dict[str, Any]:
        res = await client.get(f"https://t.me/{username}", module="email", timeout=6.0)
        if res.status_code == 200 and "tgme_page_extra" in res.text:
            m_title = re.search(r'<div class="tgme_page_title"[^>]*>\s*(?:<span[^>]*>)?([^<]+)', res.text)
            m_extra = re.search(r'<div class="tgme_page_extra">([^<]+)</div>', res.text)
            title = m_title.group(1).strip() if m_title else username
            extra = f" ({m_extra.group(1).strip()})" if m_extra else ""
            return {
                "registered": True,
                "details": f"Profil (nick türetimi): {title}{extra}",
                "confidence": evaluate_confidence("email_derived").to_dict(),
            }
        return {"registered": False, "details": "Kayıt bulunamadı", "confidence": evaluate_confidence("email_derived").to_dict()}

    tasks = {
        "Spotify": _check_spotify(),
        "Microsoft / O365": _check_microsoft(),
        "GitHub": _check_github(),
        "GitLab": _check_gitlab(),
        "Gravatar (WordPress)": _check_gravatar(),
        "Duolingo": _check_duolingo(),
        "ProtonMail PGP": _check_proton(),
        "Steam Community": _check_steam(),
        "Telegram": _check_telegram(),
        "Chess.com": _check_chess(),
        "Docker Hub": _check_docker(),
        "Archive.org": _check_archive(),
    }

    out = await asyncio.gather(*tasks.values())
    return dict(zip(tasks.keys(), out))


def extract_username_from_email(email: str) -> dict[str, Any]:
    username, domain = email.split("@", 1)
    variants = [
        username,
        username.replace(".", ""),
        username.replace("_", ""),
        re.sub(r"\d+$", "", username),
    ]
    return {
        "username": username,
        "username_variants": list(dict.fromkeys(filter(None, variants))),
        "provider": domain.split(".")[0].capitalize(),
    }


async def analyze_email(
    email: str,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    console.print(f"\n[bold cyan]🔍 E-posta Analizi:[/] [yellow]{email}[/]")

    if not validate_email_format(email):
        console.print("[red][!] Geçersiz e-posta formatı.[/red]")
        return {"error": "Invalid format", "email": email}

    _, domain = email.split("@", 1)

    mx_records, hibp_res, services = await asyncio.gather(
        get_mx_records(domain, client=client),
        check_hibp(email, client=client),
        check_registered_services(email, client=client),
    )

    mx_ok = bool(mx_records) or await check_mx_record(domain, client=client)
    username_info = extract_username_from_email(email)

    result = {
        "email": email,
        "valid_format": True,
        "domain": domain,
        "mx_record_exists": mx_ok,
        "mx_records": mx_records,
        "provider": username_info["provider"],
        "username_variants": username_info["username_variants"],
        "registered_services": services,
        "registered_count": sum(1 for s in services.values() if s.get("registered")),
        "breaches": hibp_res,
        "breach_count": len([b for b in hibp_res if isinstance(b, dict) and "Name" in b]),
        "confidence": evaluate_confidence("api_verified", reason="RFC 5322, MX ve servis kontrolleri tamamlandı").to_dict(),
    }

    _display_email_results(result)
    return result


def _display_email_results(data: dict[str, Any]) -> None:
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Alan", style="bold cyan")
    table.add_column("Değer")

    breach_count = data.get("breach_count", 0)
    breach_text = (
        f"[bold red][!] {breach_count} veri sızıntısında bulundu[/]"
        if breach_count > 0
        else "[green][+] Temiz (Sızıntı kaydı yok)[/]"
    )

    table.add_row("E-posta", data["email"])
    table.add_row("Servis Sağlayıcı", data.get("provider", "-"))
    table.add_row("Format Doğrulaması", "Geçerli (RFC 5322)")
    table.add_row("MX Sunucu Kaydı", "[green]Aktif[/]" if data.get("mx_record_exists") else "[red]Eksik / Yok[/]")
    if data.get("mx_records"):
        table.add_row("MX Sunucuları", ", ".join(data["mx_records"][:4]))
    table.add_row("Sızıntı Durumu", breach_text)
    table.add_row("Muhtemel Nickler", ", ".join(data.get("username_variants", [])))

    if breach_count > 0:
        breach_names = [b["Name"] for b in data["breaches"] if isinstance(b, dict) and "Name" in b]
        table.add_row("Sızıntı Kaynakları", ", ".join(breach_names[:5]))

    console.print(Panel(table, title="E-Posta İstihbarat Detayları", border_style="cyan"))

    services = data.get("registered_services", {})
    if services:
        srv_table = Table(title="Hesap Varlık Taraması (Account Existence Check)", border_style="#d946ef")
        srv_table.add_column("Platform", style="bold #ec4899", width=22)
        srv_table.add_column("Durum", width=14)
        srv_table.add_column("Güven", width=16)
        srv_table.add_column("Detay", style="white")

        for srv_name, srv_data in services.items():
            status_str = "[bold green][+] KAYITLI[/bold green]" if srv_data.get("registered") else "[dim][-] Yok[/dim]"
            conf_str = confidence_badge(srv_data["confidence"]) if srv_data.get("registered") and srv_data.get("confidence") else "—"
            srv_table.add_row(srv_name, status_str, conf_str, srv_data.get("details", ""))

        console.print(srv_table)
        console.print(f"[green]Tespit edilen aktif hesap sayısı: {data.get('registered_count', 0)}[/green]\n")
