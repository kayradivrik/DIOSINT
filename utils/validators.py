"""
utils/validators.py — Girdi Doğrulama ve Güvenlik Kontrolleri
=============================================================
Hedef doğrulama (domain, IP, e-posta, kullanıcı adı, koordinat),
path traversal koruması ve dosya boyutu sınırlarını yönetir.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse


DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)
EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")
USERNAME_REGEX = re.compile(r"^[A-Za-z0-9._\-@]{1,64}$")
SCAN_ID_REGEX = re.compile(r"^[A-Za-z0-9_\-]{3,64}$")


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_valid_domain(value: str) -> bool:
    clean = sanitize_domain(value)
    return bool(DOMAIN_REGEX.match(clean))


def is_valid_email(value: str) -> bool:
    return bool(EMAIL_REGEX.match(value.strip()))


def is_valid_username(value: str) -> bool:
    clean = value.strip()
    return bool(clean) and bool(USERNAME_REGEX.match(clean)) and ".." not in clean and "/" not in clean


def is_valid_scan_id(value: str) -> bool:
    return bool(SCAN_ID_REGEX.match(value.strip()))


def sanitize_domain(target: str) -> str:
    """URL veya domain girdisinden temiz alan adını çıkarır."""
    domain = target.strip().lower()
    if domain.startswith(("http://", "https://")):
        domain = urlparse(domain).netloc
    elif "/" in domain:
        domain = domain.split("/", 1)[0]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain.split(":")[0].strip().rstrip(".")


def validate_coordinates(lat: str | float, lon: str | float) -> tuple[float, float]:
    """Enlem (-90..90) ve boylam (-180..180) değerlerini doğrular."""
    lat_f = float(lat)
    lon_f = float(lon)
    if not (-90.0 <= lat_f <= 90.0):
        raise ValueError(f"Geçersiz enlem değeri: {lat} (-90 ile 90 arasında olmalıdır)")
    if not (-180.0 <= lon_f <= 180.0):
        raise ValueError(f"Geçersiz boylam değeri: {lon} (-180 ile 180 arasında olmalıdır)")
    return lat_f, lon_f


def validate_safe_file(
    file_path: str | Path,
    *,
    max_size_mb: float = 25.0,
    allowed_extensions: Optional[set[str]] = None,
    base_dir: Optional[Path] = None,
) -> Path:
    """
    Dosya yolunu path traversal, symlink kaçışı, boyut sınırı ve uzantı
    açısından doğrular.

    Raises:
        ValueError: Güvenlik veya boyut/uzantı ihlali durumunda.
        FileNotFoundError: Dosya mevcut değilse.
    """
    raw_str = str(file_path).strip().strip("\"'")
    if not raw_str:
        raise ValueError("Dosya yolu boş olamaz.")
    if "\x00" in raw_str:
        raise ValueError("Dosya yolunda geçersiz null karakteri tespit edildi.")

    candidate = Path(raw_str)
    resolved = candidate.resolve()

    if base_dir is not None:
        base_resolved = Path(base_dir).resolve()
        try:
            resolved.relative_to(base_resolved)
        except ValueError as exc:
            raise ValueError(
                f"Güvenlik ihlali: Path traversal tespit edildi ({file_path} izinli dizin dışında)."
            ) from exc

    if not resolved.exists():
        raise FileNotFoundError(f"Dosya bulunamadı: {resolved}")
    if not resolved.is_file():
        raise ValueError(f"Belirtilen yol normal bir dosya değil: {resolved}")

    size_bytes = resolved.stat().st_size
    max_bytes = int(max_size_mb * 1024 * 1024)
    if size_bytes > max_bytes:
        raise ValueError(
            f"Dosya boyutu sınırı aşıldı ({size_bytes / (1024 * 1024):.2f} MB > {max_size_mb:.1f} MB)."
        )

    if allowed_extensions is not None:
        ext = resolved.suffix.lower()
        if ext not in allowed_extensions:
            raise ValueError(
                f"Desteklenmeyen dosya uzantısı: '{ext}'. İzin verilenler: {', '.join(sorted(allowed_extensions))}"
            )

    return resolved


def sanitize_filename(name: str, max_len: int = 50) -> str:
    """Rapor/çıktı dosya adları için güvenli, traversal içermeyen isim üretir."""
    safe = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in str(name))
    safe = re.sub(r"_+", "_", safe).strip("_")
    return (safe or "target")[:max_len]


def infer_target_type(target: str) -> str:
    """Hedef dizesinin olası varlık tipini belirler."""
    val = target.strip()
    if is_valid_email(val):
        return "email"
    if is_valid_ip(val):
        return "ip"
    if val.startswith(("http://", "https://")):
        return "url"
    if is_valid_domain(val):
        return "domain"
    if Path(val).exists():
        return "file"
    return "username"
