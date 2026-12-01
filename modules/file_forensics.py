"""
modules/file_forensics.py — Dosya Adli Analizi & Hash İstihbaratı (DFIR)
=========================================================================
Yerel bir dosyanın SHA-256 / SHA-1 / MD5 özetlerini, gerçek dosya başlığını
(magic bytes), Shannon entropisini (paketlenmiş/şifreli olma ihtimali) ve
içine gömülü URL / IP / e-posta string'lerini tamamen çevrimdışı çıkarır.
Opsiyonel olarak MalwareBazaar API üzerinden SHA-256 hash sorgusu yapar.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from utils.http_client import request_with_retry

console = Console()

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"MZ", "Windows PE Executable (EXE/DLL)"),
    (b"\x7fELF", "Linux ELF Executable"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP / OOXML (DOCX/XLSX/PPTX/APK/JAR)"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"GIF87a", "GIF Image"),
    (b"GIF89a", "GIF Image"),
    (b"\x1f\x8b\x08", "GZIP Archive"),
    (b"Rar!\x1a\x07", "RAR Archive"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive"),
    (b"SQLite format 3\x00", "SQLite 3 Database"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Microsoft OLE2 (DOC/XLS/PPT)"),
]

_URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,180}")
_IP_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]{2,64}@[A-Za-z0-9.-]{2,120}\.[A-Za-z]{2,12}")


def calculate_shannon_entropy(data: bytes) -> float:
    """Bayt dizisinin Shannon entropisini (0.0 - 8.0) hesaplar."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for c in counts.values():
        p = c / length
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def detect_magic_type(header: bytes) -> str:
    """İlk baytlardan gerçek dosya türünü (magic bytes) tespit eder."""
    for sig, label in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return label
    if header.startswith(b"#!"):
        return "Unix Script (Shebang)"
    try:
        header.decode("utf-8")
        return "Plain Text / UTF-8"
    except UnicodeDecodeError:
        return "Unknown Binary"


def analyze_file_offline(file_path: str | Path) -> dict[str, Any]:
    """Verilen yerel dosya üzerinde tamamen çevrimdışı DFIR analizi yapar."""
    p = Path(file_path)
    if not p.exists() or not p.is_file():
        return {"file": str(p), "exists": False, "error": f"Dosya bulunamadı: {p}"}

    data = p.read_bytes()
    size_bytes = len(data)
    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    entropy = calculate_shannon_entropy(data[:1_048_576])  # ilk 1 MB
    magic_type = detect_magic_type(data[:32])

    # Entropi yorumu
    if entropy >= 7.2:
        entropy_note = "Yüksek (sıkıştırılmış, şifreli veya packed olabilir)"
    elif entropy >= 5.5:
        entropy_note = "Orta (standart binary veya karma veri)"
    else:
        entropy_note = "Düşük (düz metin veya yapılandırılmış veri)"

    # Gömülü IOC string çıkarımı (ilk 2 MB)
    scan_buf = data[:2_097_152]
    urls = sorted({m.decode("ascii", errors="ignore") for m in _URL_RE.findall(scan_buf)})[:30]
    ips = sorted({m.decode("ascii", errors="ignore") for m in _IP_RE.findall(scan_buf)})[:30]
    emails = sorted({m.decode("ascii", errors="ignore") for m in _EMAIL_RE.findall(scan_buf)})[:30]

    return {
        "file": str(p),
        "filename": p.name,
        "exists": True,
        "size_bytes": size_bytes,
        "magic_type": magic_type,
        "hashes": {"sha256": sha256, "sha1": sha1, "md5": md5},
        "entropy": entropy,
        "entropy_assessment": entropy_note,
        "embedded_iocs": {
            "urls": urls,
            "ips": ips,
            "emails": emails,
        },
        "malwarebazaar": None,
    }


async def analyze_file_forensics(
    file_path: str | Path,
    *,
    check_hash_intel: bool = False,
    display: bool = True,
) -> dict[str, Any]:
    """Dosya DFIR analizini çalıştırır; opsiyonel olarak MalwareBazaar hash sorgusu ekler."""
    result = analyze_file_offline(file_path)
    if not result.get("exists"):
        if display:
            console.print(f"[red]✗ {result['error']}[/red]")
        return result

    if check_hash_intel:
        sha256 = result["hashes"]["sha256"]
        resp = await request_with_retry(
            "POST",
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": sha256},
            timeout=10.0,
        )
        if resp is not None and resp.status_code == 200:
            try:
                mb = resp.json()
                qstatus = mb.get("query_status")
                if qstatus == "ok" and mb.get("data"):
                    item = mb["data"][0]
                    result["malwarebazaar"] = {
                        "known_malware": True,
                        "signature": item.get("signature"),
                        "file_type": item.get("file_type"),
                        "first_seen": item.get("first_seen"),
                        "tags": item.get("tags") or [],
                    }
                else:
                    result["malwarebazaar"] = {"known_malware": False, "status": qstatus}
            except Exception:
                pass

    if display:
        _display_forensics_result(result)

    return result


def _display_forensics_result(result: dict[str, Any]) -> None:
    table = Table(title=f"Dosya Adli Analizi (DFIR) — {result['filename']}", show_lines=True)
    table.add_column("Alan", style="cyan")
    table.add_column("Değer", style="white")
    table.add_row("Dosya Boyutu", f"{result['size_bytes']:,} bayt")
    table.add_row("Magic Type", result["magic_type"])
    table.add_row("SHA-256", result["hashes"]["sha256"])
    table.add_row("MD5", result["hashes"]["md5"])
    table.add_row("Shannon Entropisi", f"{result['entropy']} — {result['entropy_assessment']}")
    iocs = result["embedded_iocs"]
    table.add_row("Gömülü URL", str(len(iocs["urls"])))
    table.add_row("Gömülü IP", str(len(iocs["ips"])))
    table.add_row("Gömülü E-posta", str(len(iocs["emails"])))
    if result.get("malwarebazaar") is not None:
        mb = result["malwarebazaar"]
        mb_str = f"[bold red]ZARARLI ({mb.get('signature')})[/bold red]" if mb.get("known_malware") else "[green]Kayıt Yok (Temiz/Bilinmiyor)[/green]"
        table.add_row("MalwareBazaar", mb_str)
    console.print(table)
