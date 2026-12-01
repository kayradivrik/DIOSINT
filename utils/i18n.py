"""
utils/i18n.py — Çoklu Dil Desteği (Türkçe / English)
=====================================================
Terminal konsolu, CLI ve DIOSINT Studio için merkezi TR / EN dil motoru.
Tercih edilen dil data/settings.json dosyasında saklanır ve her an
değiştirilebilir.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from config import DATA_DIR

SETTINGS_FILE = DATA_DIR / "settings.json"
SUPPORTED_LANGUAGES = ("tr", "en")

_CURRENT_LANG = os.getenv("DIOSINT_LANG", "tr").strip().lower()
if _CURRENT_LANG not in SUPPORTED_LANGUAGES:
    _CURRENT_LANG = "tr"


TRANSLATIONS: dict[str, dict[str, str]] = {
    "tr": {
        "disclaimer_1": "Bu araç yalnızca yasal güvenlik testleri, sızma testi izin belgeli sistemler ve eğitim amaçlı geliştirilmiştir.",
        "disclaimer_2": "İzinsiz hedeflere karşı kullanımında tüm yasal sorumluluk kullanıcıya aittir.",
        "lang_prompt_title": "Dil Seçimi / Language Selection",
        "lang_prompt_body": "[1] Türkçe\n[2] English",
        "lang_choice_prompt": "Dil seçin / Select language",
        "lang_switched": "Dil Türkçe olarak ayarlandı.",
        "input_prompt": "Seçim >",
        "press_enter": "Devam etmek için Enter'a basın...",
        "goodbye": "DIOSINT kapatıldı. Güvenli günler!",
        "invalid_choice": "Geçersiz seçim! Lütfen menüdeki bir numarayı girin.",
        "op_cancelled": "İşlem kullanıcı tarafından iptal edildi.",
        "unexpected_error": "Beklenmeyen bir hata yakalandı (uygulama korundu):",
        "error_logged": "Ayrıntılar logs/diosint.log dosyasına kaydedildi.",
        "anon_on": "ANONİM MOD AKTİF (Tor socks5h:// — Fail-Closed, Sıfır Disk Logu)",
        "anon_off": "Standart Mod",
        "anon_blocked_active": "Anonim Mod aktifken doğrudan TCP/HTTP bağlantısı yapan Aktif Tarama güvenlik nedeniyle engellendi.",
        "menu_1": "Google Dork Recon",
        "menu_2": "Username Lookup (40+)",
        "menu_3": "Email & Breach (HIBP)",
        "menu_4": "Phone Lookup (E.164/120+)",
        "menu_5": "Full Target Recon (Oto)",
        "menu_6": "Domain / Web Tech & .map",
        "menu_7": "IP / ASN / RDAP Intel",
        "menu_8": "Discord / Server Invite",
        "menu_9": "Site Robots & Security",
        "menu_10": "Github Deep Profiler",
        "menu_11": "Dark Web (.onion)",
        "menu_12": "GEOINT / Konum",
        "menu_13": "Subdomain & DNS Takeover",
        "menu_14": "EXIF & PDF/DOCX/XLSX",
        "menu_15": "Rapor Arşivi",
        "menu_16": "Hızlı Komut Kılavuzu",
        "menu_17": "Pivot Zincirleme (--pivot)",
        "menu_18": "Geçmiş & Değişiklik (--diff)",
        "menu_19": "STIX / MISP / GraphML",
        "menu_20": "Eklenti, YAML & Önbellek",
        "menu_21": "RDAP / WHOIS İstihbaratı",
        "menu_22": "Toplu Dosya Tarama",
        "menu_23": "DIOSINT Studio (Web UI)",
        "menu_24": "Sistem Teşhisi (Doctor)",
        "menu_25": "Active Recon [YETKİLİ]",
        "menu_26": "Cyber Security Mode (Vaka)",
        "menu_27": "Anonim Mod (Tor OPSEC)",
        "menu_28": "Çevrimdışı Demo (diosint demo)",
        "menu_29": "Dil Değiştir (TR / EN)",
        "menu_00": "Exit / Çıkış",
        "case_title": "CYBER SECURITY MODE — REHBERLİ VAKA & KORELASYON SİHİRBAZI",
        "case_intro": "Bildiğiniz tüm bilgileri sırayla girin; bilmediğiniz alanları boş bırakıp Enter'a basın.\nDIOSINT girilen tüm verilerden ilgili modülleri çalıştırıp tek korelasyon grafiği ve Kanıt İzi (Evidence Ledger) çıkarır.",
        "case_no_input": "Hiçbir başlangıç bilgisi girilmedi, vaka iptal edildi.",
        "demo_title": "DIOSINT ÇEVRİMDIŞI DEMO (API ANAHTARI & AĞ TRAFİĞİ GEREKMEZ)",
        "evidence_title": "Kanıt İzi (Evidence Ledger)",
    },
    "en": {
        "disclaimer_1": "This tool is built strictly for authorized security testing, documented engagements, and educational research.",
        "disclaimer_2": "The user bears full legal responsibility for any unauthorized use.",
        "lang_prompt_title": "Language Selection / Dil Seçimi",
        "lang_prompt_body": "[1] Türkçe\n[2] English",
        "lang_choice_prompt": "Select language / Dil seçin",
        "lang_switched": "Language switched to English.",
        "input_prompt": "Input >",
        "press_enter": "Press Enter to continue...",
        "goodbye": "DIOSINT closed. Stay safe!",
        "invalid_choice": "Invalid selection! Please enter a menu number.",
        "op_cancelled": "Operation cancelled by user.",
        "unexpected_error": "Unexpected error caught (application kept running):",
        "error_logged": "Details recorded in logs/diosint.log.",
        "anon_on": "ANONYMOUS MODE ON (Tor socks5h:// — Fail-Closed, Zero Disk Logs)",
        "anon_off": "Standard Mode",
        "anon_blocked_active": "Active Recon is blocked while Anonymous Mode is active to prevent direct IP leaks.",
        "menu_1": "Google Dork Recon",
        "menu_2": "Username Lookup (40+)",
        "menu_3": "Email & Breach (HIBP)",
        "menu_4": "Phone Lookup (E.164/120+)",
        "menu_5": "Full Target Recon (Auto)",
        "menu_6": "Domain / Web Tech & .map",
        "menu_7": "IP / ASN / RDAP Intel",
        "menu_8": "Discord / Server Invite",
        "menu_9": "Site Robots & Security",
        "menu_10": "GitHub Deep Profiler",
        "menu_11": "Dark Web (.onion)",
        "menu_12": "GEOINT / Coordinates",
        "menu_13": "Subdomain & DNS Takeover",
        "menu_14": "EXIF & PDF/DOCX/XLSX",
        "menu_15": "Reports Archive",
        "menu_16": "Quick Command Guide",
        "menu_17": "Chained Pivot (--pivot)",
        "menu_18": "History & Diff (--diff)",
        "menu_19": "STIX / MISP / GraphML",
        "menu_20": "Plugins, YAML & Cache",
        "menu_21": "RDAP / WHOIS Intel",
        "menu_22": "Batch Target File Scan",
        "menu_23": "DIOSINT Studio (Web UI)",
        "menu_24": "System Health (Doctor)",
        "menu_25": "Active Recon [AUTH]",
        "menu_26": "Cyber Security Mode (Case)",
        "menu_27": "Anonymous Mode (Tor OPSEC)",
        "menu_28": "Offline Demo (diosint demo)",
        "menu_29": "Switch Language (TR / EN)",
        "menu_00": "Exit",
        "case_title": "CYBER SECURITY MODE — GUIDED CASE & CORRELATION WIZARD",
        "case_intro": "Enter every known indicator step-by-step; press Enter to skip unknown fields.\nDIOSINT will run matching passive modules, cross-correlate findings, and build a unified graph + Evidence Ledger.",
        "case_no_input": "No seed indicators provided; case investigation cancelled.",
        "demo_title": "DIOSINT OFFLINE DEMO (NO API KEYS OR NETWORK TRAFFIC REQUIRED)",
        "evidence_title": "Evidence Ledger",
    },
}


def load_saved_language(settings_path: Path = SETTINGS_FILE) -> str:
    global _CURRENT_LANG
    if settings_path.exists():
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8"))
            lang = str(data.get("lang", "")).strip().lower()
            if lang in SUPPORTED_LANGUAGES:
                _CURRENT_LANG = lang
        except Exception:
            pass
    return _CURRENT_LANG


def save_language(lang: str, settings_path: Path = SETTINGS_FILE) -> None:
    try:
        settings_path.parent.mkdir(parents=True, exist_ok=True)
        existing: dict[str, Any] = {}
        if settings_path.exists():
            try:
                existing = json.loads(settings_path.read_text(encoding="utf-8"))
            except Exception:
                existing = {}
        existing["lang"] = lang
        settings_path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    except Exception:
        pass


def set_language(lang: str, *, persist: bool = True) -> str:
    global _CURRENT_LANG
    clean = lang.strip().lower()
    if clean not in SUPPORTED_LANGUAGES:
        raise ValueError(f"Unsupported language: {lang}. Supported: {SUPPORTED_LANGUAGES}")
    _CURRENT_LANG = clean
    if persist:
        save_language(clean)
    return _CURRENT_LANG


def get_language() -> str:
    return _CURRENT_LANG


def t(key: str, **kwargs: Any) -> str:
    """Aktif dilde çeviri metnini döndürür; yoksa Türkçe veya anahtar adı döner."""
    catalog = TRANSLATIONS.get(_CURRENT_LANG, TRANSLATIONS["tr"])
    text = catalog.get(key) or TRANSLATIONS["tr"].get(key) or key
    if kwargs:
        try:
            return text.format(**kwargs)
        except Exception:
            return text
    return text
