"""
modules/token_audit.py — Çevrimdışı JWT & HTTP Cookie Güvenlik Denetçisi
=========================================================================
Yapıştırılan bir JWT token'ı veya HTTP `Set-Cookie` başlığını hiçbir ağ
isteği yapmadan yerel olarak çözer ve güvenlik zafiyetlerini raporlar:
- JWT: `alg: none`, eksik/süresi dolmuş `exp`, tehlikeli `jku`/`x5u` başlıkları,
  payload içinde hassas alanlar (password, secret, ssn vb.)
- Cookie: eksik `HttpOnly`, `Secure`, `SameSite`, aşırı geniş `Domain`,
  `__Host-` / `__Secure-` önek ihlalleri.
"""

from __future__ import annotations

import base64
import json
import time
from typing import Any

from rich.console import Console
from rich.table import Table

console = Console()

SENSITIVE_JWT_KEYS = {"password", "passwd", "secret", "api_key", "apikey", "private_key", "ssn", "credit_card", "pin"}


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def audit_jwt(token: str) -> dict[str, Any]:
    """Bir JWT token'ını çevrimdışı çözer ve güvenlik bulgularını döndürür."""
    raw = token.strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()

    parts = raw.split(".")
    if len(parts) != 3:
        return {
            "type": "jwt",
            "valid_format": False,
            "error": "Geçersiz JWT formatı (3 nokta-ayrılmış segment beklenir: header.payload.signature).",
            "issues": [],
        }

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        return {
            "type": "jwt",
            "valid_format": False,
            "error": f"JWT Base64URL/JSON çözülemedi: {exc}",
            "issues": [],
        }

    signature_present = bool(parts[2].strip())
    issues: list[dict[str, str]] = []

    alg = str(header.get("alg", "")).strip()
    if not alg or alg.lower() == "none":
        issues.append({"severity": "critical", "code": "JWT_ALG_NONE", "detail": f"Tehlikeli algoritma: `alg={alg or 'missing'}` imza doğrulamasını devre dışı bırakabilir."})
    elif alg.upper() in ("HS256", "HS384", "HS512"):
        issues.append({"severity": "info", "code": "JWT_SYMMETRIC_ALG", "detail": f"Simetrik algoritma ({alg}) kullanılıyor; güçlü bir secret anahtarı zorunludur."})

    if not signature_present:
        issues.append({"severity": "critical", "code": "JWT_EMPTY_SIGNATURE", "detail": "JWT imza (signature) bölümü boş."})

    for hdr_key in ("jku", "x5u", "jwk"):
        if hdr_key in header:
            issues.append({"severity": "high", "code": f"JWT_HEADER_{hdr_key.upper()}", "detail": f"Header içinde `{hdr_key}` alanı var; SSRF veya anahtar enjeksiyonu riski incelenmeli."})

    now = int(time.time())
    exp = payload.get("exp")
    if exp is None:
        issues.append({"severity": "medium", "code": "JWT_NO_EXP", "detail": "Token üzerinde `exp` (son kullanma) alanı yok; süresiz geçerli kalabilir."})
    elif isinstance(exp, (int, float)) and exp < now:
        issues.append({"severity": "medium", "code": "JWT_EXPIRED", "detail": f"Token süresi dolmuş (exp={int(exp)}, şu an={now})."})

    for k in payload.keys():
        if str(k).lower() in SENSITIVE_JWT_KEYS:
            issues.append({"severity": "high", "code": "JWT_SENSITIVE_CLAIM", "detail": f"JWT payload şifreli değildir; `{k}` gibi hassas veri açıkta duruyor."})

    return {
        "type": "jwt",
        "valid_format": True,
        "header": header,
        "payload": payload,
        "signature_present": signature_present,
        "issues": issues,
        "issues_count": len(issues),
    }


def audit_cookie(cookie_header: str) -> dict[str, Any]:
    """HTTP `Set-Cookie` başlığını çevrimdışı analiz eder ve güvenlik eksiklerini raporlar."""
    raw = cookie_header.strip()
    if raw.lower().startswith("set-cookie:"):
        raw = raw.split(":", 1)[1].strip()

    segments = [s.strip() for s in raw.split(";") if s.strip()]
    if not segments or "=" not in segments[0]:
        return {
            "type": "cookie",
            "valid_format": False,
            "error": "Geçersiz Set-Cookie formatı (ör. `session=abc; HttpOnly; Secure; SameSite=Lax`).",
            "issues": [],
        }

    name, value = segments[0].split("=", 1)
    name = name.strip()
    attrs: dict[str, str | bool] = {}
    for seg in segments[1:]:
        if "=" in seg:
            k, v = seg.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[seg.strip().lower()] = True

    issues: list[dict[str, str]] = []
    if not attrs.get("httponly"):
        issues.append({"severity": "high", "code": "COOKIE_NO_HTTPONLY", "detail": "`HttpOnly` bayrağı eksik; XSS durumunda JavaScript çerezi okuyabilir."})
    if not attrs.get("secure"):
        issues.append({"severity": "high", "code": "COOKIE_NO_SECURE", "detail": "`Secure` bayrağı eksik; çerez şifresiz HTTP üzerinden iletilebilir."})

    samesite = str(attrs.get("samesite", "")).lower()
    if not samesite:
        issues.append({"severity": "medium", "code": "COOKIE_NO_SAMESITE", "detail": "`SameSite` özelliği eksik; CSRF saldırılarına karşı zayıf."})
    elif samesite == "none" and not attrs.get("secure"):
        issues.append({"severity": "high", "code": "COOKIE_SAMESITE_NONE_INSECURE", "detail": "`SameSite=None` ancak `Secure` olmadan kullanılmış."})

    if name.startswith("__Host-"):
        if not attrs.get("secure") or attrs.get("domain") or attrs.get("path") != "/":
            issues.append({"severity": "medium", "code": "COOKIE_HOST_PREFIX_VIOLATION", "detail": "`__Host-` öneki `Secure`, `Path=/` ve `Domain` olmamasını gerektirir."})
    elif name.startswith("__Secure-") and not attrs.get("secure"):
        issues.append({"severity": "medium", "code": "COOKIE_SECURE_PREFIX_VIOLATION", "detail": "`__Secure-` öneki `Secure` bayrağını gerektirir."})

    return {
        "type": "cookie",
        "valid_format": True,
        "name": name,
        "value_preview": (value[:12] + "...") if len(value) > 12 else value,
        "attributes": attrs,
        "issues": issues,
        "issues_count": len(issues),
    }


def audit_token_or_cookie(raw_input: str, *, display: bool = True) -> dict[str, Any]:
    """Girdinin JWT mi yoksa Set-Cookie mi olduğunu otomatik algılayıp çevrimdışı denetler."""
    text = raw_input.strip()
    stripped = text[7:].strip() if text.lower().startswith("bearer ") else text
    if stripped.count(".") == 2 and not stripped.lower().startswith("set-cookie:"):
        result = audit_jwt(text)
    else:
        result = audit_cookie(text)

    if display:
        _display_token_audit(result)
    return result


def _display_token_audit(result: dict[str, Any]) -> None:
    if not result.get("valid_format"):
        console.print(f"[red]✗ {result.get('error')}[/red]")
        return

    title = "JWT Güvenlik Denetimi" if result["type"] == "jwt" else f"Cookie Güvenlik Denetimi ({result.get('name')})"
    table = Table(title=title, show_lines=True)
    table.add_column("Seviye", style="bold")
    table.add_column("Kod", style="cyan")
    table.add_column("Açıklama", style="white")
    issues = result.get("issues", [])
    if not issues:
        console.print(f"[green]✓ {title}: Belirgin bir yapılandırma zafiyeti tespit edilmedi.[/green]")
        return
    for iss in issues:
        sev = iss["severity"].upper()
        color = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "INFO": "cyan"}.get(sev, "white")
        table.add_row(f"[{color}]{sev}[/{color}]", iss["code"], iss["detail"])
    console.print(table)
