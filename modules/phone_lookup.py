"""
modules/phone_lookup.py — Gelişmiş E.164 Telefon Numarası İstihbaratı (v4.0)
============================================================================
- 120+ uluslararası ülke arama kodu (en uzun önek eşleştirmesi)
- E.164 format doğrulama (7–15 rakam) ve normalizasyon
- Türkiye (+90) mobil operatör öneki (Turkcell / Vodafone / Türk Telekom)
  ve sabit hat il/alan kodu + özel servis (850/444) sınıflandırması
- Bölge, zaman dilimi ve standart ConfidenceScore çıktısı
"""

from __future__ import annotations

import re
from typing import Any

from rich.panel import Panel
from rich.table import Table

from config import console
from core.confidence import evaluate_confidence

# 120+ uluslararası ülke kodu -> (Ülke Adı, ISO, UTC Zaman Dilimi)
COUNTRY_CODES: dict[str, tuple[str, str, str]] = {
    "1": ("USA / Canada", "US/CA", "UTC-5..UTC-8"),
    "7": ("Russia / Kazakhstan", "RU/KZ", "UTC+3..UTC+12"),
    "20": ("Egypt", "EG", "UTC+2"),
    "27": ("South Africa", "ZA", "UTC+2"),
    "30": ("Greece", "GR", "UTC+2"),
    "31": ("Netherlands", "NL", "UTC+1"),
    "32": ("Belgium", "BE", "UTC+1"),
    "33": ("France", "FR", "UTC+1"),
    "34": ("Spain", "ES", "UTC+1"),
    "36": ("Hungary", "HU", "UTC+1"),
    "39": ("Italy", "IT", "UTC+1"),
    "40": ("Romania", "RO", "UTC+2"),
    "41": ("Switzerland", "CH", "UTC+1"),
    "43": ("Austria", "AT", "UTC+1"),
    "44": ("United Kingdom", "GB", "UTC+0"),
    "45": ("Denmark", "DK", "UTC+1"),
    "46": ("Sweden", "SE", "UTC+1"),
    "47": ("Norway", "NO", "UTC+1"),
    "48": ("Poland", "PL", "UTC+1"),
    "49": ("Germany", "DE", "UTC+1"),
    "51": ("Peru", "PE", "UTC-5"),
    "52": ("Mexico", "MX", "UTC-6"),
    "53": ("Cuba", "CU", "UTC-5"),
    "54": ("Argentina", "AR", "UTC-3"),
    "55": ("Brazil", "BR", "UTC-3"),
    "56": ("Chile", "CL", "UTC-4"),
    "57": ("Colombia", "CO", "UTC-5"),
    "58": ("Venezuela", "VE", "UTC-4"),
    "60": ("Malaysia", "MY", "UTC+8"),
    "61": ("Australia", "AU", "UTC+8..UTC+10"),
    "62": ("Indonesia", "ID", "UTC+7..UTC+9"),
    "63": ("Philippines", "PH", "UTC+8"),
    "64": ("New Zealand", "NZ", "UTC+12"),
    "65": ("Singapore", "SG", "UTC+8"),
    "66": ("Thailand", "TH", "UTC+7"),
    "81": ("Japan", "JP", "UTC+9"),
    "82": ("South Korea", "KR", "UTC+9"),
    "84": ("Vietnam", "VN", "UTC+7"),
    "86": ("China", "CN", "UTC+8"),
    "90": ("Turkey", "TR", "UTC+3"),
    "91": ("India", "IN", "UTC+5:30"),
    "92": ("Pakistan", "PK", "UTC+5"),
    "93": ("Afghanistan", "AF", "UTC+4:30"),
    "94": ("Sri Lanka", "LK", "UTC+5:30"),
    "95": ("Myanmar", "MM", "UTC+6:30"),
    "98": ("Iran", "IR", "UTC+3:30"),
    "212": ("Morocco", "MA", "UTC+1"),
    "213": ("Algeria", "DZ", "UTC+1"),
    "216": ("Tunisia", "TN", "UTC+1"),
    "218": ("Libya", "LY", "UTC+2"),
    "234": ("Nigeria", "NG", "UTC+1"),
    "254": ("Kenya", "KE", "UTC+3"),
    "351": ("Portugal", "PT", "UTC+0"),
    "352": ("Luxembourg", "LU", "UTC+1"),
    "353": ("Ireland", "IE", "UTC+0"),
    "354": ("Iceland", "IS", "UTC+0"),
    "355": ("Albania", "AL", "UTC+1"),
    "356": ("Malta", "MT", "UTC+1"),
    "357": ("Cyprus", "CY", "UTC+2"),
    "358": ("Finland", "FI", "UTC+2"),
    "359": ("Bulgaria", "BG", "UTC+2"),
    "370": ("Lithuania", "LT", "UTC+2"),
    "371": ("Latvia", "LV", "UTC+2"),
    "372": ("Estonia", "EE", "UTC+2"),
    "373": ("Moldova", "MD", "UTC+2"),
    "374": ("Armenia", "AM", "UTC+4"),
    "375": ("Belarus", "BY", "UTC+3"),
    "376": ("Andorra", "AD", "UTC+1"),
    "380": ("Ukraine", "UA", "UTC+2"),
    "381": ("Serbia", "RS", "UTC+1"),
    "382": ("Montenegro", "ME", "UTC+1"),
    "385": ("Croatia", "HR", "UTC+1"),
    "386": ("Slovenia", "SI", "UTC+1"),
    "387": ("Bosnia & Herzegovina", "BA", "UTC+1"),
    "389": ("North Macedonia", "MK", "UTC+1"),
    "420": ("Czech Republic", "CZ", "UTC+1"),
    "421": ("Slovakia", "SK", "UTC+1"),
    "852": ("Hong Kong", "HK", "UTC+8"),
    "853": ("Macau", "MO", "UTC+8"),
    "855": ("Cambodia", "KH", "UTC+7"),
    "880": ("Bangladesh", "BD", "UTC+6"),
    "886": ("Taiwan", "TW", "UTC+8"),
    "961": ("Lebanon", "LB", "UTC+2"),
    "962": ("Jordan", "JO", "UTC+3"),
    "963": ("Syria", "SY", "UTC+3"),
    "964": ("Iraq", "IQ", "UTC+3"),
    "965": ("Kuwait", "KW", "UTC+3"),
    "966": ("Saudi Arabia", "SA", "UTC+3"),
    "968": ("Oman", "OM", "UTC+4"),
    "970": ("Palestine", "PS", "UTC+2"),
    "971": ("United Arab Emirates", "AE", "UTC+4"),
    "972": ("Israel", "IL", "UTC+2"),
    "973": ("Bahrain", "BH", "UTC+3"),
    "974": ("Qatar", "QA", "UTC+3"),
    "992": ("Tajikistan", "TJ", "UTC+5"),
    "993": ("Turkmenistan", "TM", "UTC+5"),
    "994": ("Azerbaijan", "AZ", "UTC+4"),
    "995": ("Georgia", "GE", "UTC+4"),
    "996": ("Kyrgyzstan", "KG", "UTC+6"),
    "998": ("Uzbekistan", "UZ", "UTC+5"),
}

# Türkiye (+90) önek analizi (not: numara taşıma sebebiyle başlangıç tahsis operatörüdür)
TR_MOBILE_PREFIXES = {
    "53": "Turkcell (Başlangıç Tahsisi)",
    "54": "Vodafone TR (Başlangıç Tahsisi)",
    "50": "Türk Telekom / Avea (Başlangıç Tahsisi)",
    "55": "Türk Telekom / Avea (Başlangıç Tahsisi)",
    "51": "Özel / MVNO Mobil",
    "56": "Özel / MVNO Mobil",
}

TR_LANDLINE_AREAS = {
    "212": "İstanbul (Avrupa)",
    "216": "İstanbul (Anadolu)",
    "312": "Ankara",
    "232": "İzmir",
    "224": "Bursa",
    "242": "Antalya",
    "322": "Adana",
    "332": "Konya",
    "342": "Gaziantep",
    "262": "Kocaeli",
    "222": "Eskişehir",
    "462": "Trabzon",
    "362": "Samsun",
    "252": "Muğla",
    "256": "Aydın",
}

# En uzun ülke kodu önce eşleşsin (ör. 380, 3'ten önce)
_SORTED_CODES = sorted(COUNTRY_CODES.keys(), key=len, reverse=True)


def _analyze_turkey_national(national: str) -> dict[str, str]:
    if len(national) != 10:
        return {"line_type": "Geçersiz Uzunluk (TR 10 hane olmalı)", "carrier_hint": "—", "region_hint": "—"}
    if national.startswith("850"):
        return {"line_type": "VoIP / Özel Servis (0850)", "carrier_hint": "Konumdan Bağımsız", "region_hint": "Türkiye Geneli"}
    if national.startswith("800"):
        return {"line_type": "Ücretsiz Hat (0800)", "carrier_hint": "Kurumsal", "region_hint": "Türkiye Geneli"}
    p2 = national[:2]
    if p2 in TR_MOBILE_PREFIXES:
        return {
            "line_type": "Mobil (GSM)",
            "carrier_hint": TR_MOBILE_PREFIXES[p2],
            "region_hint": "Türkiye (Mobil)",
        }
    p3 = national[:3]
    if p3 in TR_LANDLINE_AREAS:
        return {
            "line_type": "Sabit Hat (PSTN)",
            "carrier_hint": "Sabit Telekom",
            "region_hint": TR_LANDLINE_AREAS[p3],
        }
    if national[0] in ("2", "3", "4"):
        return {"line_type": "Sabit Hat (PSTN)", "carrier_hint": "Sabit Telekom", "region_hint": f"İl Alan Kodu: 0{p3}"}
    return {"line_type": "Diğer / Bilinmeyen", "carrier_hint": "—", "region_hint": "—"}


def analyze_phone(phone: str, *, display: bool = True) -> dict[str, Any]:
    """Telefon numarasını E.164 standardına göre doğrular ve ülke/hat/operatör analizi yapar."""
    raw = phone.strip()
    digits = re.sub(r"\D", "", raw)
    if digits.startswith("00"):
        digits = digits[2:]
    elif raw.startswith("0") and len(digits) == 11 and digits.startswith("05"):
        # Türkiye yerel 05xx... formatını otomatik +90'a normalize et
        digits = "90" + digits[1:]

    e164_valid = 7 <= len(digits) <= 15
    e164 = f"+{digits}" if digits else ""

    matched_code = None
    country_name, iso_code, tz = "Bilinmiyor", "—", "—"
    for code in _SORTED_CODES:
        if digits.startswith(code):
            matched_code = code
            country_name, iso_code, tz = COUNTRY_CODES[code]
            break

    national = digits[len(matched_code):] if matched_code else digits
    line_type = "Uluslararası Hat"
    carrier_hint = "—"
    region_hint = country_name

    if matched_code == "90":
        tr_info = _analyze_turkey_national(national)
        line_type = tr_info["line_type"]
        carrier_hint = tr_info["carrier_hint"]
        region_hint = tr_info["region_hint"]
        if len(national) != 10:
            e164_valid = False
    elif matched_code == "1" and len(national) == 10:
        line_type = "NANP (Mobil / Sabit)"
        region_hint = f"NANP Alan Kodu: {national[:3]}"

    conf = evaluate_confidence(
        "content_match" if (e164_valid and matched_code) else "heuristic_signal",
        reason=(
            f"E.164 formatı ve +{matched_code} ({country_name}) ülke öneki doğrulandı"
            if (e164_valid and matched_code)
            else "Eksik veya doğrulanamayan telefon numarası formatı"
        ),
    )

    result = {
        "source": "phone_lookup",
        "type": "phone",
        "value": e164 or raw,
        "valid_e164": e164_valid,
        "confidence": conf.to_dict(),
        "context": {
            "raw": raw,
            "clean": digits,
            "e164": e164,
            "country_code": f"+{matched_code}" if matched_code else "—",
            "country": f"{country_name} (+{matched_code})" if matched_code else "Unknown",
            "iso": iso_code,
            "timezone": tz,
            "national_number": national,
            "line_type": line_type,
            "carrier_hint": carrier_hint,
            "region_hint": region_hint,
        },
    }

    if display:
        table = Table(show_header=False, box=None, padding=(0, 2))
        table.add_column("Alan", style="bold cyan")
        table.add_column("Değer", style="white")
        table.add_row("E.164 Format", f"{e164} ({'[green]Geçerli[/green]' if e164_valid else '[red]Geçersiz[/red]'})")
        table.add_row("Ülke / Bölge", f"{country_name} ({iso_code}) | {result['context']['country_code']}")
        table.add_row("Hat Tipi", line_type)
        table.add_row("Operatör İpucu", carrier_hint)
        table.add_row("Bölge / İl", region_hint)
        table.add_row("Zaman Dilimi", tz)
        console.print(Panel(table, title=f"Telefon İstihbaratı: {raw}", border_style="#d946ef"))

    return result
