"""
modules/tech_fingerprint.py — Teknoloji Yığını & CMS Tespiti (Wappalyzer-lite)
===============================================================================
HTTP yanıt başlıkları, çerezler, HTML meta etiketleri ve script/link yolları
üzerinden hedef web uygulamasının kullandığı sunucu, framework, CMS, JS
kütüphaneleri ve analitik araçlarını pasif olarak çıkarır.
"""

from __future__ import annotations

import re
from typing import Any

from rich.console import Console
from rich.table import Table

from utils.http_client import request_with_retry
from utils.validators import sanitize_domain

console = Console()

TECH_RULES: list[dict[str, Any]] = [
    # Web Servers
    {"name": "Nginx", "category": "Web Server", "header": ("server", r"nginx(?:/([\d.]+))?")},
    {"name": "Apache HTTP Server", "category": "Web Server", "header": ("server", r"apache(?:/([\d.]+))?")},
    {"name": "Microsoft IIS", "category": "Web Server", "header": ("server", r"microsoft-iis(?:/([\d.]+))?")},
    {"name": "LiteSpeed", "category": "Web Server", "header": ("server", r"litespeed")},
    {"name": "Caddy", "category": "Web Server", "header": ("server", r"caddy")},
    {"name": "OpenResty", "category": "Web Server", "header": ("server", r"openresty(?:/([\d.]+))?")},
    {"name": "Gunicorn", "category": "WSGI Server", "header": ("server", r"gunicorn(?:/([\d.]+))?")},
    {"name": "Uvicorn", "category": "ASGI Server", "header": ("server", r"uvicorn")},
    # Backend / Languages
    {"name": "PHP", "category": "Language", "header": ("x-powered-by", r"php(?:/([\d.]+))?"), "cookie": r"phpsessid"},
    {"name": "ASP.NET", "category": "Framework", "header": ("x-powered-by", r"asp\.net"), "cookie": r"asp\.net_sessionid"},
    {"name": "Express.js", "category": "Framework", "header": ("x-powered-by", r"express")},
    {"name": "Laravel", "category": "Framework", "cookie": r"laravel_session|xsrf-token"},
    {"name": "Django", "category": "Framework", "cookie": r"csrftoken|sessionid", "html": r"csrfmiddlewaretoken"},
    {"name": "Ruby on Rails", "category": "Framework", "header": ("x-powered-by", r"phusion passenger"), "html": r"csrf-param.*authenticity_token"},
    {"name": "Spring Boot", "category": "Framework", "cookie": r"jsessionid"},
    # Frontend Frameworks
    {"name": "Next.js", "category": "Frontend Framework", "header": ("x-powered-by", r"next\.js"), "html": r"/_next/static/|__NEXT_DATA__"},
    {"name": "Nuxt.js", "category": "Frontend Framework", "html": r"/_nuxt/|__NUXT__"},
    {"name": "React", "category": "JS Library", "html": r"react(?:\.production)?\.min\.js|data-reactroot|__REACT_DEVTOOLS"},
    {"name": "Vue.js", "category": "JS Library", "html": r"vue(?:\.runtime)?(?:\.min)?\.js|data-v-[0-9a-f]{6,}"},
    {"name": "Angular", "category": "Frontend Framework", "html": r"ng-version=\"([\d.]+)\"|angular(?:\.min)?\.js"},
    {"name": "Svelte / SvelteKit", "category": "Frontend Framework", "html": r"__sveltekit|svelte-[a-z0-9]+"},
    {"name": "jQuery", "category": "JS Library", "html": r"jquery[-.]([\d.]+)(?:\.min)?\.js|jquery\.min\.js"},
    {"name": "Bootstrap", "category": "CSS Framework", "html": r"bootstrap(?:\.min)?\.(?:css|js)"},
    {"name": "Tailwind CSS", "category": "CSS Framework", "html": r"tailwindcss|cdn\.tailwindcss\.com"},
    # CMS & E-Commerce
    {"name": "WordPress", "category": "CMS", "html": r"/wp-content/|/wp-includes/|meta[^>]+name=[\"']generator[\"'][^>]+wordpress\s*([\d.]*)"},
    {"name": "Drupal", "category": "CMS", "header": ("x-generator", r"drupal\s*([\d.]*)"), "html": r"drupal\.js|/sites/default/files/"},
    {"name": "Joomla", "category": "CMS", "html": r"meta[^>]+name=[\"']generator[\"'][^>]+joomla|/media/jui/"},
    {"name": "Shopify", "category": "E-Commerce", "header": ("x-shopid", r".+"), "html": r"cdn\.shopify\.com|Shopify\.theme"},
    {"name": "Ghost", "category": "CMS", "header": ("x-powered-by", r"ghost"), "html": r"meta[^>]+generator[^>]+ghost"},
    {"name": "Wix", "category": "CMS", "header": ("x-wix-request-id", r".+"), "html": r"static\.wixstatic\.com"},
    {"name": "Webflow", "category": "CMS", "html": r"assets\.website-files\.com|data-wf-site"},
    # Analytics & CDN
    {"name": "Google Analytics / GTM", "category": "Analytics", "html": r"googletagmanager\.com/gtm\.js|google-analytics\.com/analytics\.js|gtag\("},
    {"name": "Cloudflare Workers / CDN", "category": "CDN / Edge", "header": ("server", r"cloudflare")},
    {"name": "Vercel", "category": "Hosting / Edge", "header": ("x-vercel-id", r".+")},
    {"name": "Netlify", "category": "Hosting / Edge", "header": ("x-nf-request-id", r".+")},
]


def fingerprint_technologies(
    headers: dict[str, str],
    html: str = "",
    set_cookies: list[str] | None = None,
) -> list[dict[str, Any]]:
    """HTTP başlıkları, çerezler ve HTML içeriğinden teknoloji yığını çıkarır."""
    norm_headers = {k.lower(): str(v) for k, v in (headers or {}).items()}
    cookie_blob = "\n".join(set_cookies or []) or norm_headers.get("set-cookie", "")
    html_snippet = (html or "")[:250_000]

    found: list[dict[str, Any]] = []
    seen: set[str] = set()

    for rule in TECH_RULES:
        evidence: list[str] = []
        version = ""

        if "header" in rule:
            h_key, h_pat = rule["header"]
            h_val = norm_headers.get(h_key, "")
            if h_val:
                m = re.search(h_pat, h_val, re.I)
                if m:
                    evidence.append(f"Header `{h_key}: {h_val[:70]}`")
                    if m.lastindex and m.group(1):
                        version = m.group(1)

        if "cookie" in rule and cookie_blob:
            m = re.search(rule["cookie"], cookie_blob, re.I)
            if m:
                evidence.append(f"Cookie `{m.group(0)}`")

        if "html" in rule and html_snippet:
            m = re.search(rule["html"], html_snippet, re.I)
            if m:
                evidence.append(f"HTML `{m.group(0)[:60]}`")
                if not version and m.lastindex and m.group(1):
                    version = m.group(1)

        if evidence and rule["name"] not in seen:
            seen.add(rule["name"])
            found.append(
                {
                    "name": rule["name"],
                    "category": rule["category"],
                    "version": version,
                    "evidence": evidence,
                }
            )

    # Meta generator genel yakalayıcı
    gen_m = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']{2,80})["\']',
        html_snippet,
        re.I,
    )
    if gen_m:
        gen_val = gen_m.group(1).strip()
        if not any(t["name"].lower() in gen_val.lower() for t in found):
            found.append(
                {
                    "name": gen_val,
                    "category": "Generator",
                    "version": "",
                    "evidence": [f"Meta generator: `{gen_val}`"],
                }
            )

    return found


async def detect_tech_stack(target: str, *, display: bool = True) -> dict[str, Any]:
    """Hedef URL/domain için Wappalyzer-lite teknoloji yığını tespiti yapar."""
    raw_target = target.strip()
    if raw_target.startswith(("http://", "https://")):
        url = raw_target
        domain = sanitize_domain(raw_target)
    else:
        domain = sanitize_domain(raw_target)
        url = f"https://{domain}"

    resp = await request_with_retry("GET", url, timeout=12.0, follow_redirects=True)
    if resp is None and url.startswith("https://"):
        url = f"http://{domain}"
        resp = await request_with_retry("GET", url, timeout=12.0, follow_redirects=True)

    if resp is None:
        result = {
            "target": domain,
            "url": url,
            "reachable": False,
            "technologies": [],
            "error": "Hedef HTTP/HTTPS üzerinden erişilemedi.",
        }
        if display:
            console.print(f"[red]✗ Teknoloji tespiti başarısız: {url} erişilemedi.[/red]")
        return result

    headers_dict = dict(resp.headers)
    set_cookies = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
    techs = fingerprint_technologies(headers_dict, resp.text, set_cookies)

    result = {
        "target": domain,
        "url": str(resp.url),
        "reachable": True,
        "status_code": resp.status_code,
        "technologies": techs,
        "count": len(techs),
    }

    if display:
        _display_tech_result(result)

    return result


def _display_tech_result(result: dict[str, Any]) -> None:
    console.print(f"\n[bold cyan]Teknoloji Yığını & CMS:[/bold cyan] {result['url']} (HTTP {result['status_code']})")
    techs = result.get("technologies", [])
    if not techs:
        console.print("[yellow]Bilinen bir teknoloji parmak izi tespit edilmedi.[/yellow]")
        return

    table = Table(title=f"Tespit Edilen Teknolojiler ({len(techs)})", show_lines=True)
    table.add_column("Teknoloji", style="bold green")
    table.add_column("Kategori", style="cyan")
    table.add_column("Sürüm", style="yellow")
    table.add_column("Kanıt", style="white")
    for t in techs:
        table.add_row(
            t["name"],
            t["category"],
            t["version"] or "-",
            ", ".join(t["evidence"]),
        )
    console.print(table)
