"""
modules/metadata_extractor.py — Medya (EXIF) ve Doküman (PDF/DOCX/XLSX) Forensics
=================================================================================
- Görsellerden (JPEG, PNG, TIFF, WEBP) EXIF kamera, yazılım ve GPS koordinat
  çıkarımı (Google Maps / Google Earth bağlantılarıyla).
- PDF, DOCX ve XLSX dosyalarından yazar, başlık, üretici/yazılım, oluşturulma
  ve değiştirilme tarihleri gibi temel doküman meta verilerinin çıkarımı.
- Dosya boyutu sınırı, path traversal doğrulaması, ZIP bombası ve bozuk/şüpheli
  dosya koruması içerir.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Optional

from PIL import Image
from PIL.ExifTags import GPSTAGS, TAGS
from rich.panel import Panel
from rich.table import Table

from config import MAX_FORENSIC_FILE_SIZE_MB, console
from core.confidence import evaluate_confidence
from utils.validators import validate_safe_file

IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".webp"}
DOCUMENT_EXTENSIONS = {".pdf", ".docx", ".xlsx"}
SUPPORTED_EXTENSIONS = IMAGE_EXTENSIONS | DOCUMENT_EXTENSIONS

MAX_XML_UNCOMPRESSED_BYTES = 2 * 1024 * 1024  # 2 MB ZIP bombası koruması
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}\b")


def _convert_to_degrees(value: Any) -> Optional[float]:
    """EXIF koordinat rasyolarını (DMS) ondalık dereceye (DD) çevirir."""
    try:
        d = float(value[0])
        m = float(value[1])
        s = float(value[2])
        return d + (m / 60.0) + (s / 3600.0)
    except Exception:
        return None


def _extract_gps(gps_info: dict[Any, Any]) -> dict[str, Any]:
    gps_data: dict[str, Any] = {}
    for key, val in gps_info.items():
        sub_name = GPSTAGS.get(key, key)
        gps_data[sub_name] = val

    lat = _convert_to_degrees(gps_data.get("GPSLatitude"))
    lat_ref = gps_data.get("GPSLatitudeRef", "N")
    if lat is not None and lat_ref != "N":
        lat = -lat

    lon = _convert_to_degrees(gps_data.get("GPSLongitude"))
    lon_ref = gps_data.get("GPSLongitudeRef", "E")
    if lon is not None and lon_ref != "E":
        lon = -lon

    result: dict[str, Any] = {}
    if lat is not None and lon is not None:
        result["latitude"] = round(lat, 6)
        result["longitude"] = round(lon, 6)
        result["maps_url"] = f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}"
        result["earth_url"] = f"https://earth.google.com/web/search/{lat:.6f},{lon:.6f}"

    if "GPSAltitude" in gps_data:
        try:
            result["altitude_meters"] = float(gps_data["GPSAltitude"])
        except Exception:
            pass

    return result


def _safe_parse_xml(xml_bytes: bytes) -> Optional[ET.Element]:
    """DOCTYPE/ENTITY (XXE/billion laughs) içeren şüpheli XML'leri reddeder."""
    head = xml_bytes[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in head:
        raise ValueError("Şüpheli XML yapısı tespit edildi (DOCTYPE/ENTITY yasaklı).")
    return ET.fromstring(xml_bytes)


def _extract_ooxml_metadata(path: Path, doc_kind: str) -> dict[str, Any]:
    """DOCX ve XLSX (OOXML ZIP) dosyalarından core.xml ve app.xml meta verilerini güvenli çıkarır."""
    metadata: dict[str, Any] = {}
    if not zipfile.is_zipfile(path):
        raise ValueError(f"Geçersiz veya bozuk {doc_kind.upper()} arşivi.")

    with zipfile.ZipFile(path, "r") as zf:
        names = set(zf.namelist())

        def _read_member_safe(member: str) -> Optional[bytes]:
            if member not in names:
                return None
            info = zf.getinfo(member)
            if info.file_size > MAX_XML_UNCOMPRESSED_BYTES:
                raise ValueError(f"Güvenlik sınırı aşıldı: {member} boyutu çok büyük (ZIP bombası koruması).")
            return zf.read(member)

        core_bytes = _read_member_safe("docProps/core.xml")
        if core_bytes:
            root = _safe_parse_xml(core_bytes)
            if root is not None:
                tag_map = {
                    "title": "Title",
                    "subject": "Subject",
                    "creator": "Author",
                    "keywords": "Keywords",
                    "description": "Description",
                    "lastModifiedBy": "LastModifiedBy",
                    "revision": "Revision",
                    "created": "CreatedDate",
                    "modified": "ModifiedDate",
                }
                for elem in root.iter():
                    local_tag = elem.tag.split("}", 1)[-1]
                    if local_tag in tag_map and elem.text and elem.text.strip():
                        metadata[tag_map[local_tag]] = elem.text.strip()

        app_bytes = _read_member_safe("docProps/app.xml")
        if app_bytes:
            root = _safe_parse_xml(app_bytes)
            if root is not None:
                app_map = {
                    "Application": "Software",
                    "AppVersion": "SoftwareVersion",
                    "Company": "Company",
                    "Manager": "Manager",
                    "Pages": "Pages",
                    "Words": "Words",
                    "Template": "Template",
                }
                for elem in root.iter():
                    local_tag = elem.tag.split("}", 1)[-1]
                    if local_tag in app_map and elem.text and elem.text.strip():
                        metadata[app_map[local_tag]] = elem.text.strip()

        if doc_kind == "xlsx":
            sheets = [n for n in names if n.startswith("xl/worksheets/sheet") and n.endswith(".xml")]
            if sheets:
                metadata["SheetCount"] = str(len(sheets))

    return metadata


def _extract_pdf_metadata(path: Path) -> dict[str, Any]:
    """PDF dosyalarından yazar, başlık, üretici ve tarih meta verilerini çıkarır."""
    metadata: dict[str, Any] = {}

    # İlk 8 byte %PDF- başlık doğrulaması
    with open(path, "rb") as fh:
        header = fh.read(8)
    if not header.startswith(b"%PDF-"):
        raise ValueError("Geçersiz PDF başlığı (%PDF- bulunamadı).")

    try:
        from pypdf import PdfReader

        reader = PdfReader(str(path), strict=False)
        metadata["Pages"] = str(len(reader.pages))
        if reader.is_encrypted:
            metadata["Encrypted"] = "True"
        info = reader.metadata
        if info:
            pdf_map = {
                "/Author": "Author",
                "/Title": "Title",
                "/Subject": "Subject",
                "/Creator": "Creator",
                "/Producer": "Producer",
                "/Keywords": "Keywords",
                "/CreationDate": "CreatedDate",
                "/ModDate": "ModifiedDate",
            }
            for raw_k, nice_k in pdf_map.items():
                val = info.get(raw_k)
                if val is not None and str(val).strip():
                    metadata[nice_k] = str(val).strip()
        return metadata
    except ImportError:
        pass
    except Exception:
        # pypdf bozuk bir PDF'de başarısız olursa salt-okuma regex fallback dene
        pass

    # Güvenli saf Python PDF Info sözlüğü fallback ayrıştırıcısı
    raw_bytes = path.read_bytes()
    text_latin = raw_bytes.decode("latin-1", errors="ignore")
    for field in ("Author", "Title", "Subject", "Creator", "Producer", "Keywords", "CreationDate", "ModDate"):
        m = re.search(rf"/{field}\s*\(([^)]{{1,300}})\)", text_latin)
        if m:
            val = m.group(1).strip()
            if val:
                metadata[field if field not in ("CreationDate", "ModDate") else ("CreatedDate" if field == "CreationDate" else "ModifiedDate")] = val
    return metadata


def _extract_emails_from_meta(meta: dict[str, Any]) -> list[str]:
    blob = " ".join(str(v) for v in meta.values())
    return sorted(set(EMAIL_RE.findall(blob)))


def extract_metadata(
    file_path: str | Path,
    *,
    max_size_mb: float = MAX_FORENSIC_FILE_SIZE_MB,
    base_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Görsel (EXIF/GPS) veya doküman (PDF/DOCX/XLSX) meta verilerini güvenli
    sınırlarla çıkarır.
    """
    try:
        path = validate_safe_file(
            file_path,
            max_size_mb=max_size_mb,
            allowed_extensions=SUPPORTED_EXTENSIONS,
            base_dir=base_dir,
        )
    except FileNotFoundError:
        console.print(f"[red]Dosya bulunamadı:[/] {file_path}")
        return {"error": "File not found", "exif_found": False, "metadata_found": False}
    except ValueError as exc:
        console.print(f"[red]Güvenlik/Doğrulama Hatası:[/] {exc}")
        return {"error": str(exc), "exif_found": False, "metadata_found": False}

    ext = path.suffix.lower()
    conf = evaluate_confidence("embedded_metadata")
    result: dict[str, Any] = {
        "file_name": path.name,
        "file_path": str(path),
        "file_type": ext.lstrip("."),
        "file_size_kb": round(path.stat().st_size / 1024, 2),
        "exif_found": False,
        "metadata_found": False,
        "metadata": {},
        "gps": {},
        "extracted_emails": [],
        "confidence": conf.to_dict(),
    }

    try:
        if ext in IMAGE_EXTENSIONS:
            with Image.open(path) as img:
                result["format"] = img.format
                result["dimensions"] = f"{img.width}x{img.height}"
                result["mode"] = img.mode

                exif = img.getexif()
                if not exif:
                    console.print(f"[yellow][-] {path.name} içinde EXIF verisi bulunamadı.[/yellow]")
                    return result

                result["exif_found"] = True
                result["metadata_found"] = True
                for tag_id, value in exif.items():
                    tag_name = TAGS.get(tag_id, tag_id)
                    if tag_name == "GPSInfo" and isinstance(value, dict):
                        result["gps"] = _extract_gps(value)
                    elif isinstance(value, (str, int, float)):
                        result["metadata"][str(tag_name)] = str(value).strip()

                if not result["gps"]:
                    try:
                        gps_ifd = exif.get_ifd(0x8825)
                        if gps_ifd:
                            result["gps"] = _extract_gps(gps_ifd)
                    except Exception:
                        pass

        elif ext == ".pdf":
            result["format"] = "PDF"
            meta = _extract_pdf_metadata(path)
            result["metadata"] = meta
            result["metadata_found"] = bool(meta)
            result["exif_found"] = bool(meta)

        elif ext in (".docx", ".xlsx"):
            kind = ext.lstrip(".")
            result["format"] = kind.upper()
            meta = _extract_ooxml_metadata(path, kind)
            result["metadata"] = meta
            result["metadata_found"] = bool(meta)
            result["exif_found"] = bool(meta)

        result["extracted_emails"] = _extract_emails_from_meta(result["metadata"])

    except Exception as exc:
        result["error"] = str(exc)
        console.print(f"[red]Forensics ayrıştırma hatası:[/] {exc}")
        return result

    _display_metadata(result)
    return result


def _display_metadata(data: dict[str, Any]) -> None:
    fmt = data.get("format", data.get("file_type", "Dosya"))
    table = Table(
        title=f"Medya & Doküman Forensics Analizi: {data.get('file_name')}",
        border_style="#d946ef",
    )
    table.add_column("Parametre", style="bold #ec4899", width=24)
    table.add_column("Değer", style="white")

    if data.get("dimensions"):
        table.add_row("Format & Çözünürlük", f"{fmt} ({data.get('dimensions')})")
    else:
        table.add_row("Format", str(fmt))
    table.add_row("Dosya Boyutu", f"{data.get('file_size_kb')} KB")

    meta = data.get("metadata", {})
    notable_keys = [
        ("Author", "Yazar / Oluşturan"),
        ("LastModifiedBy", "Son Düzenleyen"),
        ("Title", "Başlık"),
        ("Subject", "Konu"),
        ("Keywords", "Anahtar Kelimeler"),
        ("Creator", "Oluşturucu Yazılım"),
        ("Producer", "Üretici (Producer)"),
        ("Software", "İşletim / Yazılım"),
        ("SoftwareVersion", "Yazılım Sürümü"),
        ("Company", "Şirket / Kurum"),
        ("CreatedDate", "Oluşturulma Tarihi"),
        ("ModifiedDate", "Değiştirilme Tarihi"),
        ("Pages", "Sayfa Sayısı"),
        ("SheetCount", "Çalışma Sayfası Sayısı"),
        ("Make", "Cihaz Markası"),
        ("Model", "Cihaz Modeli"),
        ("DateTime", "Çekim Tarihi / Saati"),
        ("DateTimeOriginal", "Orijinal Çekim"),
        ("LensModel", "Lens Bilgisi"),
    ]
    shown: set[str] = set()
    for key, label in notable_keys:
        if key in meta and meta[key]:
            table.add_row(label, str(meta[key]))
            shown.add(key)

    for key, val in meta.items():
        if key not in shown and val:
            table.add_row(str(key), str(val)[:120])

    console.print(table)

    if data.get("extracted_emails"):
        console.print(f"[bold cyan]Meta Veride Tespit Edilen E-postalar:[/] {', '.join(data['extracted_emails'])}")

    gps = data.get("gps", {})
    if gps.get("latitude") is not None and gps.get("longitude") is not None:
        gps_text = (
            f"[bold green]Enlem (Lat):[/] {gps['latitude']}\n"
            f"[bold green]Boylam (Lon):[/] {gps['longitude']}\n\n"
            f"[bold cyan]Google Harita:[/] {gps['maps_url']}\n"
            f"[bold cyan]Google Earth:[/] {gps['earth_url']}"
        )
        console.print(Panel(gps_text, title="[+] Tespit Edilen GPS Koordinatları", border_style="green"))
    elif data.get("file_type") in ("jpg", "jpeg", "png", "tif", "tiff", "webp"):
        console.print("[dim][i]Fotoğrafta gömülü GPS konum bilgisi yok.[/i][/dim]\n")
