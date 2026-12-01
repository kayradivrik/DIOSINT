"""
config.py — Merkezi Konfigürasyon (v3.0)
=========================================
API anahtarları, SQLite veritabanı yolu, TTL önbellek, rate-limit,
proxy/Tor ve eklenti/kural dizin ayarları .env dosyasından yüklenir.
Asla API anahtarlarınızı bu dosyaya doğrudan yazmayın!
"""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console

BASE_DIR = Path(__file__).parent
RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", BASE_DIR))

# .env dosyasını proje kök dizininden (veya exe çalışma dizininden) yükle
load_dotenv(Path.cwd() / ".env")
load_dotenv(BASE_DIR / ".env")

# Windows console encoding fix for Unicode & Emojis (pytest stdout capture ile uyumlu)
if sys.platform == "win32" and "pytest" not in sys.modules:
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        try:
            sys.stdout = io.TextIOWrapper(
                sys.stdout.buffer, encoding="utf-8", errors="replace", line_buffering=True
            )
            sys.stderr = io.TextIOWrapper(
                sys.stderr.buffer, encoding="utf-8", errors="replace", line_buffering=True
            )
        except Exception:
            pass
    console = Console(file=sys.stdout, force_terminal=False, highlight=False, legacy_windows=False)
else:
    console = Console()

# ─── Sürüm ve Dizin Yolları ──────────────────────────────────────────────────
VERSION = "4.0.0"

REPORTS_DIR = Path(os.getenv("DIOSINT_REPORTS_DIR", str(BASE_DIR / "reports")))
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

DATA_DIR = Path(os.getenv("DIOSINT_DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

LOGS_DIR = Path(os.getenv("DIOSINT_LOGS_DIR", str(BASE_DIR / "logs")))
LOGS_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = Path(os.getenv("DIOSINT_DB_PATH", str(DATA_DIR / "diosint.db")))
CACHE_DB_PATH = Path(os.getenv("DIOSINT_CACHE_DB_PATH", str(DATA_DIR / "cache.db")))

RULES_DIR = Path(os.getenv("DIOSINT_RULES_DIR", str(RESOURCE_DIR / "rules")))
PLUGINS_DIR = Path(os.getenv("DIOSINT_PLUGINS_DIR", str(RESOURCE_DIR / "plugins")))

# ─── Webhook & DIOSINT Studio Web Ayarları ───────────────────────────────────
WEBHOOK_DISCORD_URL = os.getenv("WEBHOOK_DISCORD_URL", "")
WEBHOOK_SLACK_URL = os.getenv("WEBHOOK_SLACK_URL", "")
WEBHOOK_TELEGRAM_TOKEN = os.getenv("WEBHOOK_TELEGRAM_TOKEN", "")
WEBHOOK_TELEGRAM_CHAT_ID = os.getenv("WEBHOOK_TELEGRAM_CHAT_ID", "")

STUDIO_HOST = os.getenv("DIOSINT_STUDIO_HOST", "127.0.0.1")
STUDIO_PORT = int(os.getenv("DIOSINT_STUDIO_PORT", "8080"))

# ─── Önbellek (TTL Cache) Ayarları ───────────────────────────────────────────
CACHE_ENABLED = os.getenv("CACHE_ENABLED", "true").lower() == "true"
CACHE_TTL_SECONDS = int(os.getenv("CACHE_TTL", "86400"))  # Varsayılan: 24 saat

# ─── API Anahtarları ─────────────────────────────────────────────────────────
SHODAN_API_KEY = os.getenv("SHODAN_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")

# ─── HTTP, Rate-Limit & Dayanıklılık Ayarları ────────────────────────────────
DEFAULT_TIMEOUT = float(os.getenv("DEFAULT_TIMEOUT", "15"))  # saniye
DEFAULT_RETRIES = int(os.getenv("DEFAULT_RETRIES", "3"))
BACKOFF_BASE = float(os.getenv("BACKOFF_BASE", "0.8"))
BACKOFF_MAX = float(os.getenv("BACKOFF_MAX", "12.0"))
RATE_LIMIT_DELAY = float(os.getenv("RATE_LIMIT_DELAY", "1.5"))
MAX_CONCURRENT = int(os.getenv("MAX_CONCURRENT", "10"))

# Modül bazlı eşzamanlılık sınırları (Semaphore)
MODULE_CONCURRENCY: dict[str, int] = {
    "username": 12,
    "subdomains": 6,
    "web_recon": 8,
    "email": 8,
    "ip": 6,
    "darkweb": 3,
    "geoint": 2,
    "default": MAX_CONCURRENT,
}

# Alan adı bazlı minimum istek aralığı (saniye) — rate-limit koruması
DOMAIN_MIN_INTERVALS: dict[str, float] = {
    "api.github.com": 0.6,
    "crt.sh": 1.2,
    "nominatim.openstreetmap.org": 1.1,
    "haveibeenpwned.com": 1.6,
    "otx.alienvault.com": 0.8,
    "web.archive.org": 1.0,
    "api.hackertarget.com": 1.0,
    "default": 0.15,
}

# ─── Forensics & Pivot Güvenlik Sınırları ────────────────────────────────────
MAX_FORENSIC_FILE_SIZE_MB = float(os.getenv("MAX_FORENSIC_FILE_SIZE_MB", "25"))
PIVOT_MAX_DEPTH = int(os.getenv("PIVOT_MAX_DEPTH", "2"))
PIVOT_MAX_PER_TYPE = int(os.getenv("PIVOT_MAX_PER_TYPE", "5"))

# ─── Proxy & Tor Ayarları ────────────────────────────────────────────────────
USE_TOR = os.getenv("USE_TOR", "false").lower() == "true"
TOR_SOCKS_PROXY = os.getenv("TOR_SOCKS_PROXY", "socks5h://127.0.0.1:9050")
PROXY_LIST_FILE = BASE_DIR / "proxies.txt"

# ─── User-Agent Havuzu (Offline Rotasyon) ────────────────────────────────────
USER_AGENTS: list[str] = [
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
    ),
    (
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
    ),
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0"
    ),
    (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) "
        "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15"
    ),
    (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0"
    ),
]

DEFAULT_HEADERS = {
    "User-Agent": USER_AGENTS[0],
    "Accept-Language": "en-US,en;q=0.9",
}

# ─── Kullanıcı Adı Platformları (40+ Platform, YAML kural fallback'i) ────────
USERNAME_PLATFORMS = {
    # Geliştirici & Kodlama
    "GitHub":        {"url": "https://github.com/{username}", "cat": "Geliştirici"},
    "GitLab":        {"url": "https://gitlab.com/{username}", "cat": "Geliştirici"},
    "HackerNews":    {"url": "https://news.ycombinator.com/user?id={username}", "cat": "Geliştirici"},
    "StackOverflow": {"url": "https://stackoverflow.com/users/{username}", "cat": "Geliştirici"},
    "Codeforces":    {"url": "https://codeforces.com/profile/{username}", "cat": "Geliştirici"},
    "LeetCode":      {"url": "https://leetcode.com/{username}", "cat": "Geliştirici"},
    "Dev.to":        {"url": "https://dev.to/{username}", "cat": "Geliştirici"},
    "DockerHub":     {"url": "https://hub.docker.com/u/{username}", "cat": "Geliştirici"},
    "Kaggle":        {"url": "https://www.kaggle.com/{username}", "cat": "Geliştirici"},
    "PyPI":          {"url": "https://pypi.org/user/{username}", "cat": "Geliştirici"},

    # Sosyal Ağlar & İçerik
    "Twitter/X":     {"url": "https://twitter.com/{username}", "cat": "Sosyal Medya"},
    "Reddit":        {"url": "https://www.reddit.com/user/{username}", "cat": "Sosyal Medya"},
    "Instagram":     {"url": "https://www.instagram.com/{username}", "cat": "Sosyal Medya"},
    "TikTok":        {"url": "https://www.tiktok.com/@{username}", "cat": "Sosyal Medya"},
    "YouTube":       {"url": "https://www.youtube.com/@{username}", "cat": "Sosyal Medya"},
    "LinkedIn":      {"url": "https://www.linkedin.com/in/{username}", "cat": "Sosyal Medya"},
    "Pinterest":     {"url": "https://www.pinterest.com/{username}", "cat": "Sosyal Medya"},
    "Tumblr":        {"url": "https://{username}.tumblr.com", "cat": "Sosyal Medya"},
    "Flickr":        {"url": "https://www.flickr.com/people/{username}", "cat": "Sosyal Medya"},
    "Threads":       {"url": "https://www.threads.net/@{username}", "cat": "Sosyal Medya"},

    # Yayıncılık & Blog
    "Medium":        {"url": "https://medium.com/@{username}", "cat": "Yayın & Blog"},
    "Substack":      {"url": "https://{username}.substack.com", "cat": "Yayın & Blog"},
    "WordPress":     {"url": "https://{username}.wordpress.com", "cat": "Yayın & Blog"},
    "Blogger":       {"url": "https://{username}.blogspot.com", "cat": "Yayın & Blog"},
    "Pastebin":      {"url": "https://pastebin.com/u/{username}", "cat": "Yayın & Blog"},

    # Tasarım & Yaratıcılık
    "Behance":       {"url": "https://www.behance.net/{username}", "cat": "Tasarım"},
    "Dribbble":      {"url": "https://dribbble.com/{username}", "cat": "Tasarım"},
    "ArtStation":    {"url": "https://www.artstation.com/{username}", "cat": "Tasarım"},
    "SoundCloud":    {"url": "https://soundcloud.com/{username}", "cat": "Tasarım"},
    "Bandcamp":      {"url": "https://bandcamp.com/{username}", "cat": "Tasarım"},

    # Oyun & Topluluk
    "Steam":         {"url": "https://steamcommunity.com/id/{username}", "cat": "Oyun & Topluluk"},
    "Twitch":        {"url": "https://www.twitch.tv/{username}", "cat": "Oyun & Topluluk"},
    "Chess.com":     {"url": "https://www.chess.com/member/{username}", "cat": "Oyun & Topluluk"},
    "Lichess":       {"url": "https://lichess.org/@/{username}", "cat": "Oyun & Topluluk"},
    "Roblox":        {"url": "https://www.roblox.com/user.aspx?username={username}", "cat": "Oyun & Topluluk"},

    # Güvenlik & Kripto
    "Keybase":       {"url": "https://keybase.io/{username}", "cat": "Güvenlik & Kimlik"},
    "Bugcrowd":      {"url": "https://bugcrowd.com/{username}", "cat": "Güvenlik & Kimlik"},
    "HackerOne":     {"url": "https://hackerone.com/{username}", "cat": "Güvenlik & Kimlik"},
    "TryHackMe":     {"url": "https://tryhackme.com/p/{username}", "cat": "Güvenlik & Kimlik"},
    "HackTheBox":    {"url": "https://app.hackthebox.com/users/{username}", "cat": "Güvenlik & Kimlik"},
}
