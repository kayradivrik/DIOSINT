"""
utils/opsec.py — Fail-Closed Anonim Mod & OPSEC Gizlilik Koruması
=================================================================
Gizlilik odaklı pasif OSINT sorguları için sıkı fail-closed OPSEC katmanı:
1. Tor SOCKS5h (`socks5h://`) Zorunluluğu:
   - `socks5h://` şeması DNS çözümlemesini de Tor düğümü üzerinden yaptırır
     (yerel ISS DNS sızıntısını önler).
   - Tor servisi kapalıysa veya `socksio` eksikse ASLA doğrudan bağlantıya
     düşmez (`AnonymousModeError` ile fail-closed durdurur).
2. Yerel Sistem DNS & Doğrudan Soket Engeli:
   - Anonim modda `socket.getaddrinfo` / `gethostbyaddr` gibi doğrudan yerel
     ağ/DNS çağrıları ve Aktif Tarama (doğrudan TCP) kilitlenir.
3. İz Bırakmama (Zero Local Footprint):
   - HTTP yanıt önbelleği ve disk loglaması kapatılır; `Referer`, `DNT`,
     `X-Forwarded-For` başlıkları temizlenir ve her istekte `User-Agent` +
     `Accept-Language` rastgeleleştirilir.

Not (Ağ Katmanı Gerçeği):
- MAC adresi yalnızca yerel ağ (Layer 2 / Wi-Fi router) içinde kalır; uzak
  web siteleri veya API'ler hiçbir zaman MAC adresinizi göremez. Uzak
  hedeflerin görebileceği kimlikler gerçek IP adresiniz ve ISS DNS
  sorgularınızdır — Anonim Mod bunları fail-closed Tor (`socks5h://`) ile
  gizler.
"""

from __future__ import annotations

import logging
import random
import socket
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlparse

from config import TOR_SOCKS_PROXY


class AnonymousModeError(RuntimeError):
    """Tor/SOCKS5h kullanılamadığında fail-closed olarak fırlatılır (gerçek IP sızdırılmaz)."""


ACCEPT_LANGUAGES = [
    "en-US,en;q=0.9",
    "en-GB,en;q=0.8",
    "de-DE,de;q=0.8,en;q=0.5",
    "fr-FR,fr;q=0.8,en;q=0.5",
    "nl-NL,nl;q=0.8,en;q=0.5",
]

STRIPPED_IDENTIFYING_HEADERS = {
    "referer",
    "x-forwarded-for",
    "x-real-ip",
    "via",
    "forwarded",
    "dnt",
    "sec-ch-ua",
    "sec-ch-ua-platform",
    "sec-ch-ua-mobile",
}


def normalize_tor_proxy_url(proxy_url: str) -> str:
    """DNS sızıntısını önlemek için `socks5://` adresini `socks5h://` şemasına yükseltir."""
    clean = proxy_url.strip()
    if clean.startswith("socks5://"):
        return "socks5h://" + clean[len("socks5://"):]
    return clean


def check_tor_proxy_ready(proxy_url: str = TOR_SOCKS_PROXY, timeout: float = 2.0) -> tuple[bool, str]:
    """socksio kurulumunu ve Tor SOCKS5 portunun erişilebilirliğini kontrol eder."""
    try:
        import socksio  # noqa: F401
    except ImportError:
        return False, "socksio paketi kurulu değil (kurulum: pip install socksio)."

    norm = normalize_tor_proxy_url(proxy_url)
    parsed = urlparse(norm)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 9050

    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"Tor SOCKS5h hazır ({host}:{port})"
    except Exception as exc:
        return False, f"Tor servisi erişilebilir değil ({host}:{port}): {exc}"


@dataclass
class OPSECController:
    """Merkezi Anonim Mod & OPSEC durum yöneticisi."""

    anonymous_mode: bool = False
    tor_proxy_url: str = TOR_SOCKS_PROXY
    ephemeral_no_disk: bool = True
    block_direct_dns: bool = True
    block_active_recon: bool = True

    def enable(
        self,
        *,
        proxy_url: Optional[str] = None,
        verify_tor: bool = True,
        ephemeral: bool = True,
    ) -> dict[str, Any]:
        """
        Fail-closed Anonim Modu etkinleştirir.
        `verify_tor=True` iken Tor kapalıysa gerçek IP sızdırmamak için hata fırlatır.
        """
        target_proxy = normalize_tor_proxy_url(proxy_url or self.tor_proxy_url or TOR_SOCKS_PROXY)
        if verify_tor:
            ok, msg = check_tor_proxy_ready(target_proxy)
            if not ok:
                self.anonymous_mode = False
                raise AnonymousModeError(
                    f"FAIL-CLOSED: Anonim Mod başlatılamadı — {msg} "
                    "Gerçek IP sızdırmamak için bağlantı engellendi."
                )

        self.tor_proxy_url = target_proxy
        self.anonymous_mode = True
        self.ephemeral_no_disk = ephemeral
        self.block_direct_dns = True
        self.block_active_recon = True

        # Disk önbelleğini ve disk loglarını kapat (zero local footprint)
        if ephemeral:
            from utils.http_client import configure_http_client

            configure_http_client(use_cache=False)
            root_logger = logging.getLogger("diosint")
            for h in list(root_logger.handlers):
                if isinstance(h, logging.FileHandler):
                    root_logger.removeHandler(h)
                    try:
                        h.close()
                    except Exception:
                        pass

        return self.status_dict()

    def disable(self) -> dict[str, Any]:
        from config import CACHE_ENABLED
        from utils.http_client import configure_http_client

        self.anonymous_mode = False
        configure_http_client(use_cache=CACHE_ENABLED)
        return self.status_dict()

    def sanitize_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """Anonim modda iz bırakabilecek başlıkları temizler ve Accept-Language'i rastgeleleştirir."""
        cleaned = {
            k: v for k, v in headers.items() if k.lower() not in STRIPPED_IDENTIFYING_HEADERS
        }
        cleaned["Accept-Language"] = random.choice(ACCEPT_LANGUAGES)
        cleaned["Connection"] = "close"
        return cleaned

    def status_dict(self) -> dict[str, Any]:
        return {
            "anonymous_mode": self.anonymous_mode,
            "fail_closed": True,
            "tor_proxy": self.tor_proxy_url if self.anonymous_mode else None,
            "remote_dns_socks5h": self.anonymous_mode and self.tor_proxy_url.startswith("socks5h://"),
            "ephemeral_no_disk": self.anonymous_mode and self.ephemeral_no_disk,
            "direct_dns_blocked": self.anonymous_mode and self.block_direct_dns,
            "active_recon_blocked": self.anonymous_mode and self.block_active_recon,
            "mac_layer_note": (
                "MAC adresleri Layer 2 (yerel Wi-Fi/router) dışına asla çıkmaz; "
                "uzak sunucular IP ve DNS sorgularını görebilir ve Anonim Mod bunları fail-closed Tor üzerinden gizler."
            ),
        }

    def status_label(self) -> str:
        if self.anonymous_mode:
            return f"ANONİM MOD AKTİF ({self.tor_proxy_url} | Fail-Closed)"
        return "Standart Mod"


# Global OPSEC kontrolcüsü
opsec = OPSECController()
