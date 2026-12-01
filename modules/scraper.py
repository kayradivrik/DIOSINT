"""
modules/scraper.py — Derin Web Teknolojisi, Pasif Güvenlik ve Sistem Dosyası Denetimi
=====================================================================================
- YAML kurallarından yüklenen 55+ teknoloji imzası (Frontend, Backend, CMS, CDN, WAF, Analytics)
- SSL/TLS sertifika ve protokol incelemesi
- DNS güvenlik kayıtları (SPF/DMARC/MX)
- HTTP güvenlik başlığı puanlaması ve 5 pasif güvenlik denetimi
- robots.txt, sitemap.xml, .well-known/security.txt içerik ayrıştırması
- HTML/JS içinde referans verilen .map (source map) dosyalarının pasif tespiti
"""

from __future__ import annotations

import asyncio
import datetime
import re
import socket
import ssl
from typing import Any, Mapping, Optional
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from rich.table import Table

from config import DEFAULT_TIMEOUT, console
from core.confidence import evaluate_confidence
from core.plugin_manager import plugin_manager
from utils.http_client import ResilientHTTPClient, http_client

# ─── REGEX PATTERNS ──────────────────────────────────────────────────────────

EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Z|a-z]{2,7}\b")
PHONE_PATTERN = re.compile(r"""(?:(?:\+|00)[\d\s\-\(\)]{7,15}|0[\d\s\-\(\)]{9,14})""", re.VERBOSE)
SOURCEMAP_COMMENT_RE = re.compile(r"sourceMappingURL\s*=\s*([^\s'\"*]+)")

SOCIAL_PATTERNS = {
    "Twitter/X": re.compile(r"(?:twitter\.com|x\.com)/([A-Za-z0-9_]{1,50})"),
    "Instagram": re.compile(r"instagram\.com/([A-Za-z0-9_.]{1,50})"),
    "LinkedIn":  re.compile(r"linkedin\.com/(?:in|company)/([A-Za-z0-9\-]{1,100})"),
    "GitHub":    re.compile(r"github\.com/([A-Za-z0-9\-]{1,100})"),
    "Facebook":  re.compile(r"facebook\.com/([A-Za-z0-9.]{1,100})"),
    "YouTube":   re.compile(r"youtube\.com/(?:@|c/|user/)?([A-Za-z0-9_\-]{1,100})"),
    "Telegram":  re.compile(r"t\.me/([A-Za-z0-9_]{3,50})"),
    "Discord":   re.compile(r"discord\.(?:gg|com/invite)/([A-Za-z0-9\-]{3,50})"),
}

# YAML yüklenemezse kullanılacak yerleşik teknoloji imzaları
TECH_SIGNATURES: dict[str, dict[str, Any]] = {
    "Next.js": {"cat": "Frontend", "patterns": [r"/_next/", r"__NEXT_DATA__", r"next/dist/"]},
    "React": {"cat": "Frontend", "patterns": [r"react(?:\.production)?(?:\.min)?\.js", r"react-dom", r"data-reactroot"]},
    "Vue.js": {"cat": "Frontend", "patterns": [r"vue(?:\.runtime)?(?:\.min)?\.js", r"v-data-", r"data-v-[a-f0-9]"]},
    "Nuxt.js": {"cat": "Frontend", "patterns": [r"/_nuxt/", r"__NUXT__"]},
    "Angular": {"cat": "Frontend", "patterns": [r"ng-version", r"ng-app", r"<app-root"]},
    "Django": {"cat": "Backend", "patterns": [r"csrftoken", r"csrfmiddlewaretoken", r"django"]},
    "Laravel": {"cat": "Backend", "patterns": [r"laravel_session", r"XSRF-TOKEN", r"laravel"]},
    "WordPress": {"cat": "CMS", "patterns": [r"/wp-content/", r"/wp-includes/", r"wp-json"]},
    "Shopify": {"cat": "E-Commerce", "patterns": [r"cdn\.shopify\.com", r"Shopify\.theme"]},
    "Cloudflare": {"cat": "CDN/Proxy", "patterns": [r"cloudflare", r"cf-ray", r"cf-cache-status"]},
}


def detect_technologies(
    html: str,
    headers: Mapping[str, str],
    signatures: Optional[dict[str, dict[str, Any]]] = None,
) -> dict[str, list[str]]:
    """HTML içeriği ve HTTP başlıklarından YAML + yerleşik imzalarla teknolojileri tespit eder."""
    active_sigs = signatures or plugin_manager.load_tech_signatures(fallback=TECH_SIGNATURES)
    categorized: dict[str, list[str]] = {}
    lower_headers = {k.lower(): v for k, v in headers.items()}
    combined_headers = " ".join(f"{k}: {v}" for k, v in lower_headers.items())
    combined_target = html + "\n" + combined_headers

    server = lower_headers.get("server")
    if server:
        categorized.setdefault("Web Server", []).append(server)
    powered_by = lower_headers.get("x-powered-by")
    if powered_by:
        categorized.setdefault("Backend", []).append(f"Powered-by: {powered_by}")

    for tech_name, info in active_sigs.items():
        cat = info["cat"]
        for p in info["patterns"]:
            if re.search(p, combined_target, re.IGNORECASE):
                categorized.setdefault(cat, []).append(tech_name)
                break

    for cat in categorized:
        categorized[cat] = sorted(set(categorized[cat]))

    return categorized


# ─── PASİF SİSTEM DOSYASI VE SOURCE MAP AYRIŞTIRICILARI ──────────────────────

def parse_robots_txt(text: str) -> dict[str, Any]:
    disallow: list[str] = []
    allow: list[str] = []
    sitemaps: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        k, v = [p.strip() for p in line.split(":", 1)]
        kl = k.lower()
        if kl == "disallow" and v:
            disallow.append(v)
        elif kl == "allow" and v:
            allow.append(v)
        elif kl == "sitemap" and v:
            sitemaps.append(v)
    return {
        "disallow_count": len(disallow),
        "disallow_sample": disallow[:15],
        "allow_count": len(allow),
        "sitemaps": sitemaps[:10],
    }


def parse_sitemap_xml(text: str) -> dict[str, Any]:
    locs = re.findall(r"<loc>\s*([^<]+?)\s*</loc>", text, re.IGNORECASE)
    return {
        "url_count": len(locs),
        "sample_urls": locs[:10],
    }


def parse_security_txt(text: str) -> dict[str, Any]:
    fields: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = [p.strip() for p in line.split(":", 1)]
        fields.setdefault(k, []).append(v)
    return {k: (v[0] if len(v) == 1 else v) for k, v in fields.items()}


def extract_sourcemap_candidates(html: str, base_url: str, max_candidates: int = 10) -> list[str]:
    """
    HTML ve satır içi JS/CSS referanslarından pasif olarak kontrol edilecek
    .map (source map) aday URL'lerini çıkarır.
    """
    candidates: list[str] = []
    seen: set[str] = set()
    base_host = urlparse(base_url).netloc.lower()

    def _add(url_str: str) -> None:
        if len(candidates) >= max_candidates:
            return
        full = urljoin(base_url, url_str.strip())
        parsed = urlparse(full)
        if parsed.scheme in ("http", "https") and parsed.netloc.lower() == base_host and full not in seen:
            seen.add(full)
            candidates.append(full)

    # 1. Doğrudan HTML içindeki sourceMappingURL= yorumları
    for m in SOURCEMAP_COMMENT_RE.findall(html):
        if not m.startswith("data:"):
            _add(m)

    # 2. <script src="...js"> ve <link href="...css"> referanslarından .map adayları
    soup = BeautifulSoup(html, "lxml")
    for tag in soup.find_all("script", src=True):
        src = str(tag["src"]).split("?", 1)[0]
        if src.endswith(".js"):
            _add(src + ".map")
        elif src.endswith(".map"):
            _add(src)
    for tag in soup.find_all("link", href=True):
        href = str(tag["href"]).split("?", 1)[0]
        if href.endswith(".css"):
            _add(href + ".map")
        elif href.endswith(".map"):
            _add(href)

    return candidates


async def discover_source_maps(
    html: str,
    base_url: str,
    client: ResilientHTTPClient = http_client,
    max_candidates: int = 8,
) -> list[dict[str, Any]]:
    """HTML içinde referans verilen .map dosyalarının erişilebilirliğini pasif olarak denetler."""
    candidates = extract_sourcemap_candidates(html, base_url, max_candidates=max_candidates)
    if not candidates:
        return []

    async def _check_map(map_url: str) -> dict[str, Any]:
        res = await client.get(map_url, module="web_recon", timeout=5.0, follow_redirects=False)
        accessible = False
        valid_map = False
        if res.status_code == 200 and res.text:
            snippet = res.text[:500]
            if '"mappings"' in snippet or '"sources"' in snippet or '"version"' in snippet:
                accessible = True
                valid_map = True
        return {
            "map_url": map_url,
            "status_code": res.status_code,
            "accessible": accessible,
            "valid_sourcemap": valid_map,
            "confidence": evaluate_confidence(
                "content_match" if valid_map else "http_status_only",
                reason="Source map JSON şeması (version/sources/mappings) doğrulandı"
                if valid_map
                else "Source map doğrulanamadı",
            ).to_dict(),
        }

    return list(await asyncio.gather(*(_check_map(u) for u in candidates)))


# ─── 5 TEMEL PASİF GÜVENLİK VE ZAFİYET DENETİMİ ─────────────────────────────

def audit_cookies(headers: httpx.Headers | Mapping[str, str]) -> dict[str, Any]:
    """1. Çerezlerin HttpOnly, Secure ve SameSite bayraklarını denetler."""
    if isinstance(headers, httpx.Headers):
        set_cookies = headers.get_list("set-cookie")
    else:
        val = headers.get("set-cookie") or headers.get("Set-Cookie")
        set_cookies = [val] if val else []

    if not set_cookies:
        return {"status": "info", "label": "[-] Bilgi", "details": "Sayfada çerez atanmadı"}

    total = len(set_cookies)
    missing_httponly = sum(1 for c in set_cookies if "httponly" not in c.lower())
    missing_secure = sum(1 for c in set_cookies if "secure" not in c.lower())
    missing_samesite = sum(1 for c in set_cookies if "samesite" not in c.lower())

    issues = []
    if missing_httponly:
        issues.append(f"{missing_httponly}/{total} çerezde HttpOnly eksik (XSS riski)")
    if missing_secure:
        issues.append(f"{missing_secure}/{total} çerezde Secure eksik (Sniffing riski)")
    if missing_samesite:
        issues.append(f"{missing_samesite}/{total} çerezde SameSite eksik (CSRF riski)")

    if issues:
        return {"status": "warn", "label": "[!] Uyarı", "details": "; ".join(issues)}
    return {"status": "safe", "label": "[+] Güvenli", "details": f"{total} çerez tam korumalı (HttpOnly, Secure, SameSite)"}


async def audit_cors(target_url: str, client: ResilientHTTPClient = http_client) -> dict[str, Any]:
    """2. CORS başlıklarında Origin reflection veya yetkisiz erişim denetimi yapar."""
    test_origin = "https://evil-osint-test.com"
    res = await client.get(
        target_url,
        module="web_recon",
        headers={"Origin": test_origin},
        timeout=5.0,
        use_cache=False,
    )
    if not res.ok and res.status_code is None:
        return {"status": "info", "label": "[-] Bilgi", "details": "CORS yanıtı alınamadı"}

    lower_h = {k.lower(): v for k, v in res.headers.items()}
    allow_origin = lower_h.get("access-control-allow-origin")
    allow_creds = lower_h.get("access-control-allow-credentials", "").lower() == "true"

    if allow_origin == test_origin:
        if allow_creds:
            return {"status": "critical", "label": "[!] Kritik", "details": "Kritik Zafiyet: Yabancı Origin yansıtıldı ve Credentials açık"}
        return {"status": "warn", "label": "[!] Uyarı", "details": "Dinamik Origin yansıtması tespit edildi"}
    if allow_origin == "*":
        if allow_creds:
            return {"status": "critical", "label": "[!] Kritik", "details": "Hatalı CORS: Wildcard (*) ve Credentials aktif"}
        return {"status": "info", "label": "[-] Bilgi", "details": "Wildcard (*) genel API erişimi açık"}
    return {"status": "safe", "label": "[+] Güvenli", "details": "Yabancı Origin reddedildi"}


def audit_email_spoofing(dns_intel: dict[str, Any]) -> dict[str, Any]:
    """3. SPF ve DMARC kayıtlarına göre e-posta sahteciliği (Spoofing) zafiyetini denetler."""
    dmarc = dns_intel.get("dmarc", "Yok")
    if dmarc == "Yok":
        return {
            "status": "critical",
            "label": "[!] Kritik",
            "details": "DMARC kaydı yok! Alan adı adına sahte e-posta gönderilebilir (Spoofable)",
        }
    if "p=none" in dmarc:
        return {
            "status": "warn",
            "label": "[!] Uyarı",
            "details": "DMARC yalnızca izleme modunda (p=none), sahte mailler engellenmiyor",
        }
    if "p=reject" in dmarc or "p=quarantine" in dmarc:
        return {
            "status": "safe",
            "label": "[+] Güvenli",
            "details": "DMARC politikası aktif (p=quarantine/reject), sahte mailler engelleniyor",
        }
    return {"status": "info", "label": "[-] Bilgi", "details": "DMARC analizi yapılamadı"}


def audit_ssl_security(ssl_info: dict[str, Any]) -> dict[str, Any]:
    """4. SSL/TLS protokol sürümü ve sertifika kalan gün sayısını denetler."""
    if not ssl_info.get("valid"):
        return {"status": "critical", "label": "[!] Kritik", "details": "SSL/TLS sertifikası geçersiz veya yok"}

    tls_ver = ssl_info.get("tls_version", "")
    expires_str = ssl_info.get("expires", "")
    issues = []

    if tls_ver in ("TLSv1", "TLSv1.1", "SSLv3"):
        issues.append(f"Eski ve güvensiz protokol ({tls_ver})")

    days_left = None
    if expires_str and expires_str != "-":
        try:
            exp_date = datetime.datetime.strptime(expires_str, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc
            )
            now = datetime.datetime.now(datetime.timezone.utc)
            days_left = (exp_date - now).days
            if days_left < 0:
                issues.append("Sertifika süresi dolmuş!")
            elif days_left < 15:
                issues.append(f"Acil: Sertifika bitimine {days_left} gün kaldı")
            elif days_left < 30:
                issues.append(f"Uyarı: Sertifika bitimine {days_left} gün kaldı")
        except Exception:
            pass

    if issues:
        return {"status": "warn", "label": "[!] Uyarı", "details": "; ".join(issues)}
    days_str = f"({days_left} gün geçerli)" if days_left is not None else ""
    return {"status": "safe", "label": "[+] Güvenli", "details": f"{tls_ver} aktif {days_str}".strip()}


async def audit_sensitive_files(target_url: str, client: ResilientHTTPClient = http_client) -> dict[str, Any]:
    """5. Kazara açık bırakılmış standart sistem ve yedek dosyalarını pasif olarak denetler."""
    checks = [
        ("/.git/HEAD", "ref:", "Kritik: .git deposu açıkta"),
        ("/.env", "=", "Kritik: .env konfigürasyon dosyası açıkta"),
        ("/phpinfo.php", "phpinfo", "Uyarı: phpinfo sayfası erişilebilir"),
    ]

    found = []
    for path, keyword, label in checks:
        full_url = urljoin(target_url, path)
        res = await client.get(full_url, module="web_recon", timeout=4.0, follow_redirects=False)
        if res.status_code == 200 and keyword in res.text:
            found.append(f"{label} ({path})")

    if found:
        return {"status": "critical", "label": "[!] Kritik", "details": "; ".join(found)}
    return {"status": "safe", "label": "[+] Güvenli", "details": "Açıkta kritik sistem/git dosyası bulunamadı"}


# ─── SSL VE DNS ANALİZİ ──────────────────────────────────────────────────────

def inspect_ssl_certificate(domain: str, port: int = 443) -> dict[str, Any]:
    """Hedef sunucunun SSL/TLS sertifikasını ve protokol sürümünü inceler."""
    try:
        ctx = ssl.create_default_context()
        with ctx.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(5.0)
            s.connect((domain, port))
            cert = s.getpeercert()
            tls_version = s.version()

            issuer_dict = dict(x[0] for x in cert.get("issuer", []))
            subject_dict = dict(x[0] for x in cert.get("subject", []))
            sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]

            return {
                "tls_version": tls_version,
                "issuer": issuer_dict.get("organizationName") or issuer_dict.get("commonName", "Unknown"),
                "subject": subject_dict.get("commonName", domain),
                "expires": cert.get("notAfter", "-"),
                "sans_count": len(sans),
                "sample_sans": sans[:6],
                "valid": True,
            }
    except Exception as e:
        return {"valid": False, "error": str(e)}


async def inspect_dns_security(domain: str, client: ResilientHTTPClient = http_client) -> dict[str, Any]:
    """Google DoH üzerinden SPF, DMARC ve MX kayıtlarını sorgular."""
    dns_intel: dict[str, Any] = {"spf": "Yok", "dmarc": "Yok", "mx": []}

    r_txt, r_dmarc, r_mx = await asyncio.gather(
        client.get("https://dns.google/resolve", params={"name": domain, "type": "TXT"}, module="web_recon", timeout=6.0),
        client.get("https://dns.google/resolve", params={"name": f"_dmarc.{domain}", "type": "TXT"}, module="web_recon", timeout=6.0),
        client.get("https://dns.google/resolve", params={"name": domain, "type": "MX"}, module="web_recon", timeout=6.0),
    )

    try:
        if r_txt.ok and r_txt.json():
            for a in r_txt.json().get("Answer", []) or []:
                data = str(a.get("data", ""))
                if "v=spf1" in data:
                    dns_intel["spf"] = data.strip('"')
        if r_dmarc.ok and r_dmarc.json():
            for a in r_dmarc.json().get("Answer", []) or []:
                data = str(a.get("data", ""))
                if "v=DMARC1" in data:
                    dns_intel["dmarc"] = data.strip('"')
        if r_mx.ok and r_mx.json():
            answers = r_mx.json().get("Answer", []) or []
            dns_intel["mx"] = [str(a.get("data", "")).split()[-1].rstrip(".") for a in answers if "data" in a][:6]
    except Exception:
        pass

    return dns_intel


def analyze_security_headers(headers: Mapping[str, str]) -> dict[str, Any]:
    """HTTP güvenlik başlıklarını puanlar ve denetler."""
    lower_keys = {k.lower() for k in headers.keys()}
    sec_headers = {
        "Strict-Transport-Security (HSTS)": "strict-transport-security" in lower_keys,
        "Content-Security-Policy (CSP)": "content-security-policy" in lower_keys,
        "X-Frame-Options (Clickjacking)": "x-frame-options" in lower_keys,
        "X-Content-Type-Options": "x-content-type-options" in lower_keys,
        "Referrer-Policy": "referrer-policy" in lower_keys,
        "Permissions-Policy": "permissions-policy" in lower_keys,
    }
    present_count = sum(1 for v in sec_headers.values() if v)
    score = int((present_count / len(sec_headers)) * 100)
    grade = "A+" if score == 100 else "A" if score >= 80 else "B" if score >= 50 else "C" if score >= 30 else "F"
    return {"score": score, "grade": grade, "details": sec_headers}


# ─── ANA TARAMA FONKSİYONU ───────────────────────────────────────────────────

async def scrape_target(
    target_url: str,
    *args: Any,
    depth: int = 1,
    client: ResilientHTTPClient = http_client,
    **kwargs: Any,
) -> dict[str, Any]:
    """Hedef web sitesinde derinlemesine teknoloji, altyapı, sistem dosyası ve pasif güvenlik denetimi yapar."""
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    parsed = urlparse(target_url)
    domain = parsed.netloc
    hostname = parsed.hostname or domain.split(":")[0]
    ssl_port = parsed.port or 443

    console.print(f"\n[bold cyan][*] Derin Web ve Güvenlik Keşfi Başlatılıyor:[/] [yellow]{target_url}[/]")
    console.print("[dim]Teknolojiler (55+ imza), SSL/TLS, Çerezler, CORS, DMARC, robots/sitemap/security.txt ve .map analiz ediliyor...[/]\n")

    result: dict[str, Any] = {
        "url": target_url,
        "domain": domain,
        "title": "",
        "status_code": None,
        "technologies": {},
        "ssl_cert": {},
        "dns_security": {},
        "security_headers": {},
        "security_audits": {},
        "meta": {},
        "emails": [],
        "phones": [],
        "social_links": {},
        "endpoints": {
            "robots_txt": False,
            "sitemap_xml": False,
            "security_txt": False,
            "robots_details": {},
            "sitemap_details": {},
            "security_txt_details": {},
        },
        "source_maps": [],
        "links": {"internal_count": 0, "external_count": 0},
        "confidence": evaluate_confidence("api_verified", reason="Doğrudan pasif HTTP/TLS yanıt analizi").to_dict(),
    }

    ssl_task = asyncio.to_thread(inspect_ssl_certificate, hostname, ssl_port)
    dns_task = inspect_dns_security(hostname, client=client)
    cors_task = audit_cors(target_url, client=client)
    files_task = audit_sensitive_files(target_url, client=client)

    main_res = await client.get(target_url, module="web_recon", timeout=DEFAULT_TIMEOUT)
    if main_res.status_code is not None:
        result["status_code"] = main_res.status_code
        html = (main_res.text or "")[:2_000_000]
        soup = BeautifulSoup(html, "lxml")

        title_tag = soup.find("title")
        result["title"] = title_tag.get_text(strip=True) if title_tag else ""
        desc = soup.find("meta", attrs={"name": "description"}) or soup.find("meta", attrs={"property": "og:description"})
        result["meta"]["description"] = desc.get("content", "").strip() if desc else ""

        hdrs = main_res.raw_headers if main_res.raw_headers is not None else main_res.headers
        result["technologies"] = detect_technologies(html, hdrs)
        result["security_headers"] = analyze_security_headers(hdrs)
        cookie_audit = audit_cookies(hdrs)

        result["emails"] = sorted(set(EMAIL_PATTERN.findall(html)))[:15]
        raw_phones = PHONE_PATTERN.findall(html)
        result["phones"] = sorted(set(p.strip() for p in raw_phones if 7 <= len(p.strip()) <= 18))[:10]

        socials = {}
        for platform, pattern in SOCIAL_PATTERNS.items():
            matches = list(set(pattern.findall(html)))
            if matches:
                socials[platform] = matches[:3]
        result["social_links"] = socials

        internal, external = set(), set()
        for a in soup.find_all("a", href=True):
            href = urljoin(target_url, a["href"])
            host = urlparse(href).netloc
            if host == domain:
                internal.add(href)
            elif host:
                external.add(host)
        result["links"]["internal_count"] = len(internal)
        result["links"]["external_count"] = len(external)

        r_robots, r_sitemap, r_sec, smaps = await asyncio.gather(
            client.get(urljoin(target_url, "/robots.txt"), module="web_recon", timeout=5.0),
            client.get(urljoin(target_url, "/sitemap.xml"), module="web_recon", timeout=5.0),
            client.get(urljoin(target_url, "/.well-known/security.txt"), module="web_recon", timeout=5.0),
            discover_source_maps(html, target_url, client=client),
        )

        if r_robots.status_code == 200 and (r_robots.text or "").strip():
            result["endpoints"]["robots_txt"] = True
            result["endpoints"]["robots_details"] = parse_robots_txt(r_robots.text)
        sitemap_body = (r_sitemap.text or "").lower()
        if r_sitemap.status_code == 200 and ("<urlset" in sitemap_body or "<sitemapindex" in sitemap_body):
            result["endpoints"]["sitemap_xml"] = True
            result["endpoints"]["sitemap_details"] = parse_sitemap_xml(r_sitemap.text)
        sec_body = (r_sec.text or "").lower()
        if r_sec.status_code == 200 and ("contact:" in sec_body or "expires:" in sec_body):
            result["endpoints"]["security_txt"] = True
            result["endpoints"]["security_txt_details"] = parse_security_txt(r_sec.text)

        result["source_maps"] = smaps
    else:
        result["error"] = main_res.error or "Sayfa açılamadı"
        cookie_audit = {"status": "info", "label": "[-] Bilgi", "details": "Sayfa açılamadı"}

    ssl_res, dns_res, cors_res, files_res = await asyncio.gather(
        ssl_task, dns_task, cors_task, files_task
    )
    result["ssl_cert"] = ssl_res
    result["dns_security"] = dns_res

    spoofing_audit = audit_email_spoofing(dns_res)
    ssl_audit = audit_ssl_security(ssl_res)
    exposed_maps = [m for m in result["source_maps"] if m.get("accessible")]
    sourcemap_audit = (
        {
            "status": "warn",
            "label": "[!] Uyarı",
            "details": f"{len(exposed_maps)} adet erişilebilir .map (source map) dosyası tespit edildi",
        }
        if exposed_maps
        else {"status": "safe", "label": "[+] Güvenli", "details": "Referans verilen açık .map dosyası tespit edilmedi"}
    )

    result["security_audits"] = {
        "Çerez Güvenlik Bayrakları": cookie_audit,
        "CORS Yapılandırması": cors_res,
        "E-Posta Sahteciliği (DMARC/SPF)": spoofing_audit,
        "SSL/TLS Protokol & Süre": ssl_audit,
        "Kritik Dosya İfşası": files_res,
        "Source Map (.map) İfşası": sourcemap_audit,
    }

    _display_recon_results(result)
    return result


def _display_recon_results(data: dict[str, Any]) -> None:
    """Sonuçları temiz Rich tablolarıyla sunar."""
    summary_table = Table(title=f"Web İstihbaratı: {data.get('domain')}", border_style="#d946ef")
    summary_table.add_column("Parametre", style="bold #ec4899", width=24)
    summary_table.add_column("Bilgi", style="white")

    summary_table.add_row("Site Başlığı", data.get("title") or "—")
    summary_table.add_row("HTTP Durumu", str(data.get("status_code")))

    ssl_info = data.get("ssl_cert", {})
    if ssl_info.get("valid"):
        ssl_str = f"{ssl_info.get('tls_version')} | Sağlayıcı: {ssl_info.get('issuer')} (Bitiş: {ssl_info.get('expires', '')[:11]})"
    else:
        ssl_str = "[red]SSL Hatası / Yok[/red]"
    summary_table.add_row("SSL/TLS Sertifikası", ssl_str)

    sec_hdr = data.get("security_headers", {})
    summary_table.add_row(
        "Güvenlik Başlık Puanı",
        f"[bold magenta]{sec_hdr.get('grade', '-')}[/bold magenta] ({sec_hdr.get('score', 0)}/100)",
    )

    dns_sec = data.get("dns_security", {})
    summary_table.add_row("SPF Kaydı", dns_sec.get("spf", "Yok"))
    summary_table.add_row("DMARC Politikası", dns_sec.get("dmarc", "Yok"))
    if dns_sec.get("mx"):
        summary_table.add_row("E-posta Sunucuları (MX)", ", ".join(dns_sec["mx"]))

    ep = data.get("endpoints", {})
    ep_str = (
        f"robots.txt: {'[+] Var' if ep.get('robots_txt') else '[-] Yok'} | "
        f"sitemap.xml: {'[+] Var' if ep.get('sitemap_xml') else '[-] Yok'} | "
        f"security.txt: {'[+] Var' if ep.get('security_txt') else '[-] Yok'}"
    )
    summary_table.add_row("Sistem Dosyaları", ep_str)

    exposed_maps = [m["map_url"] for m in data.get("source_maps", []) if m.get("accessible")]
    if exposed_maps:
        summary_table.add_row("Açık Source Map (.map)", ", ".join(exposed_maps[:3]))

    console.print(summary_table)

    audits = data.get("security_audits", {})
    if audits:
        audit_table = Table(title="Güvenlik & Yapılandırma Denetimi", border_style="red")
        audit_table.add_column("Denetim Başlığı", style="bold yellow", width=32)
        audit_table.add_column("Durum", width=14)
        audit_table.add_column("Detay & Risk Değerlendirmesi", style="white")

        for audit_name, audit_data in audits.items():
            status = audit_data.get("status", "info")
            st_str = {
                "critical": "[bold red][!] KRİTİK[/bold red]",
                "warn": "[bold yellow][!] UYARI[/bold yellow]",
                "safe": "[bold green][+] GÜVENLİ[/bold green]",
            }.get(status, "[dim][-] BİLGİ[/dim]")
            audit_table.add_row(audit_name, st_str, audit_data.get("details", ""))

        console.print(audit_table)

    techs = data.get("technologies", {})
    if techs:
        tech_table = Table(title="Tespit Edilen Teknoloji Yığını (Tech Stack)", border_style="cyan")
        tech_table.add_column("Kategori", style="bold cyan", width=20)
        tech_table.add_column("Kullanılan Teknolojiler & Kütüphaneler", style="white")
        for cat, items in techs.items():
            tech_table.add_row(cat, ", ".join(items))
        console.print(tech_table)
    else:
        console.print("[yellow][-] Belirgin teknoloji imzası tespit edilemedi.[/yellow]")

    emails = data.get("emails", [])
    phones = data.get("phones", [])
    socials = data.get("social_links", {})
    if emails or phones or socials:
        contact_table = Table(title="İletişim & Sosyal Ağ İzleri", border_style="green")
        contact_table.add_column("Tip", style="bold green", width=18)
        contact_table.add_column("Bulunan Veriler", style="white")
        if emails:
            contact_table.add_row("E-Posta Adresleri", ", ".join(emails))
        if phones:
            contact_table.add_row("Telefon Numaraları", ", ".join(phones))
        if socials:
            soc_text = " | ".join(f"{k}: {', '.join(v)}" for k, v in socials.items())
            contact_table.add_row("Sosyal Profiller", soc_text)
        console.print(contact_table)

    console.print()
