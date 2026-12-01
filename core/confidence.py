"""
core/confidence.py — Standart Güven Skoru (Confidence Score) Motoru
===================================================================
Her OSINT bulgusunu ve varlık ilişkisini kanıt kalitesine göre
HIGH / MEDIUM / LOW düzeylerinde ve 0.00–1.00 arası sayısal skorla
puanlar.
"""

from __future__ import annotations

from typing import Optional

from core.models import ConfidenceLevel, ConfidenceScore


# Bilinen kanıt türlerine göre temel güven katsayıları
EVIDENCE_PROFILES: dict[str, tuple[ConfidenceLevel, float, str]] = {
    "api_verified": (
        ConfidenceLevel.HIGH,
        0.95,
        "Doğrulanmış resmi API yanıtı ile teyit edildi",
    ),
    "dns_direct": (
        ConfidenceLevel.HIGH,
        0.92,
        "Doğrudan DNS çözümleme / DoH kaydı ile doğrulandı",
    ),
    "ssl_peer_cert": (
        ConfidenceLevel.HIGH,
        0.95,
        "Sunucu TLS el sıkışması ve X.509 sertifikasından doğrudan okundu",
    ),
    "embedded_metadata": (
        ConfidenceLevel.HIGH,
        0.90,
        "Dosya içi gömülü EXIF veya doküman meta verisinden doğrudan çıkarıldı",
    ),
    "breach_api": (
        ConfidenceLevel.HIGH,
        0.93,
        "HaveIBeenPwned / resmi ihlal API kaydı ile eşleşti",
    ),
    "multi_source_passive": (
        ConfidenceLevel.HIGH,
        0.85,
        "Birden fazla bağımsız pasif istihbarat kaynağında doğrulandı",
    ),
    "passive_ct_log": (
        ConfidenceLevel.MEDIUM,
        0.72,
        "Certificate Transparency (crt.sh) pasif kaydından elde edildi",
    ),
    "passive_third_party": (
        ConfidenceLevel.MEDIUM,
        0.65,
        "Üçüncü parti pasif istihbarat kaynağından elde edildi",
    ),
    "content_match": (
        ConfidenceLevel.MEDIUM,
        0.70,
        "HTTP yanıt gövdesi / içerik imzası eşleşmesi ile tespit edildi",
    ),
    "html_signature": (
        ConfidenceLevel.MEDIUM,
        0.75,
        "HTML / HTTP başlık teknoloji imzası ile eşleşti",
    ),
    "email_derived": (
        ConfidenceLevel.MEDIUM,
        0.55,
        "E-posta yerel bölümünden veya kısmi eşleşmeden türetildi",
    ),
    "http_status_only": (
        ConfidenceLevel.LOW,
        0.35,
        "Yalnızca HTTP durum kodu (200) tabanlı doğrulanmamış eşleşme",
    ),
    "heuristic_signal": (
        ConfidenceLevel.LOW,
        0.40,
        "Pasif sezgisel (heuristic) sinyal; manuel doğrulama önerilir",
    ),
    "darkweb_index": (
        ConfidenceLevel.LOW,
        0.38,
        "Tor arama indeksi metin eşleşmesi; içerik doğrulanmadı",
    ),
    "inferred": (
        ConfidenceLevel.LOW,
        0.30,
        "Dolaylı korelasyon veya çıkarım",
    ),
}


def score_to_level(score: float) -> ConfidenceLevel:
    """Sayısal güven skorunu HIGH / MEDIUM / LOW etiketine dönüştürür."""
    if score >= 0.80:
        return ConfidenceLevel.HIGH
    if score >= 0.45:
        return ConfidenceLevel.MEDIUM
    return ConfidenceLevel.LOW


def evaluate_confidence(
    evidence_type: str,
    *,
    reason: Optional[str] = None,
    score_override: Optional[float] = None,
    corroborating_sources: int = 1,
) -> ConfidenceScore:
    """
    Kanıt tipine ve destekleyici kaynak sayısına göre standart ConfidenceScore üretir.

    Args:
        evidence_type: EVIDENCE_PROFILES içindeki kanıt kategorisi.
        reason: Özel gerekçe metni (belirtilmezse varsayılan kullanılır).
        score_override: 0.0 - 1.0 arası manuel skor geçersiz kılması.
        corroborating_sources: Aynı bulguyu doğrulayan bağımsız kaynak sayısı.
    """
    base_level, base_score, default_reason = EVIDENCE_PROFILES.get(
        evidence_type,
        (ConfidenceLevel.LOW, 0.40, "Sınıflandırılmamış pasif bulgu"),
    )

    score = float(score_override) if score_override is not None else base_score

    # Çoklu bağımsız kaynak doğrulaması güven skorunu artırır (maks 0.98)
    if corroborating_sources > 1 and score_override is None:
        boost = min(0.18, 0.08 * (corroborating_sources - 1))
        score = min(0.98, score + boost)

    score = max(0.05, min(1.0, score))
    level = score_to_level(score) if (score_override is not None or corroborating_sources > 1) else base_level

    final_reason = reason or default_reason
    if corroborating_sources > 1 and not reason:
        final_reason = f"{default_reason} ({corroborating_sources} bağımsız kaynak)"

    return ConfidenceScore(level=level, score=round(score, 3), reason=final_reason)


def confidence_badge(confidence: ConfidenceScore | dict) -> str:
    """Rich terminal çıktıları için renkli güven rozeti üretir."""
    if isinstance(confidence, dict):
        level = str(confidence.get("level", "LOW")).upper()
        score = float(confidence.get("score", 0.0))
    else:
        level = confidence.level.value
        score = confidence.score

    pct = int(round(score * 100))
    if level == "HIGH":
        return f"[bold green]HIGH ({pct}%)[/bold green]"
    if level == "MEDIUM":
        return f"[bold yellow]MEDIUM ({pct}%)[/bold yellow]"
    return f"[bold red]LOW ({pct}%)[/bold red]"
