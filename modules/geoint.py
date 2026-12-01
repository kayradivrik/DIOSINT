"""
modules/geoint.py — Coğrafi Konum İstihbaratı (GEOINT)
======================================================
OpenStreetMap Nominatim API ile enlem/boylam koordinatlarından
ters coğrafi kodlama (adres, Google Maps & uydu linki) üretir.
"""

from __future__ import annotations

from typing import Any

from rich.panel import Panel

from config import console
from core.confidence import evaluate_confidence
from utils.http_client import ResilientHTTPClient, http_client
from utils.validators import validate_coordinates


async def lookup_coords(
    lat: str | float,
    lon: str | float,
    *,
    client: ResilientHTTPClient = http_client,
) -> dict[str, Any]:
    try:
        lat_f, lon_f = validate_coordinates(lat, lon)
    except ValueError as exc:
        console.print(f"[red][!] {exc}[/]")
        return {"error": str(exc)}

    console.print(f"\n[*] Koordinatlar çözümleniyor: [yellow]{lat_f}, {lon_f}[/]")
    url = f"https://nominatim.openstreetmap.org/reverse?lat={lat_f}&lon={lon_f}&format=json"

    res = await client.get(url, module="geoint", timeout=10.0)
    if not res.ok:
        console.print(f"[red][!] Nominatim hatası: {res.error or res.status_code}[/]")
        return {}

    try:
        data = res.json() or {}
    except Exception as exc:
        console.print(f"[red][!] JSON ayrıştırma hatası: {exc}[/]")
        return {}

    address = data.get("display_name", "Adres kaydı bulunamadı")
    maps_link = f"https://www.google.com/maps?q={lat_f},{lon_f}"
    satellite = f"https://www.google.com/maps/@{lat_f},{lon_f},18z/data=!3m1!1e3"

    data["maps_url"] = maps_link
    data["satellite_url"] = satellite
    data["confidence"] = evaluate_confidence(
        "api_verified", reason="OpenStreetMap Nominatim ters coğrafi kodlama yanıtı"
    ).to_dict()

    console.print(
        Panel(
            f"[bold]Çözümlenen Adres:[/] {address}\n\n"
            f"[bold]Google Maps:[/] {maps_link}\n"
            f"[bold]Uydu Görünümü:[/] {satellite}",
            title="GEOINT Sonuçları",
            border_style="green",
        )
    )
    return data
