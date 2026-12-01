"""
scripts/build_exe.py — DIOSINT Windows Tek-Dosya (.exe) Paketleyici
===================================================================
PyInstaller kullanarak DIOSINT'i Python kurulu olmayan Windows makinelerde
çalışabilecek bağımsız `.exe` dosyalarına paketler:
- dist/DIOSINT-Console.exe (İnteraktif Neon Konsol + TR/EN Dil Seçimi)
- dist/DIOSINT-CLI.exe     (Komut Satırı + DIOSINT Studio Web Sunucusu)

Kullanım:
    python scripts/build_exe.py           # İkisini de derler
    python scripts/build_exe.py --console # Yalnızca interaktif konsol .exe
    python scripts/build_exe.py --cli     # Yalnızca CLI .exe
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _build_target(entry: str, exe_name: str) -> None:
    sep = ";" if sys.platform == "win32" else ":"
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        exe_name,
        "--add-data",
        f"{ROOT / 'rules'}{sep}rules",
        "--add-data",
        f"{ROOT / 'plugins'}{sep}plugins",
        "--add-data",
        f"{ROOT / 'web' / 'templates'}{sep}web/templates",
        "--hidden-import",
        "uvicorn.logging",
        "--hidden-import",
        "uvicorn.loops.auto",
        "--hidden-import",
        "uvicorn.protocols.http.auto",
        "--hidden-import",
        "socksio",
        str(ROOT / entry),
    ]
    print(f"[*] Derleniyor: {exe_name} ({entry})...")
    subprocess.run(cmd, cwd=str(ROOT), check=True)
    out = ROOT / "dist" / (f"{exe_name}.exe" if sys.platform == "win32" else exe_name)
    print(f"[+] Hazır: {out}")


def main() -> None:
    parser = argparse.ArgumentParser(description="DIOSINT PyInstaller EXE Builder")
    parser.add_argument("--console", action="store_true", help="Yalnızca DIOSINT-Console.exe üret")
    parser.add_argument("--cli", action="store_true", help="Yalnızca DIOSINT-CLI.exe üret")
    args = parser.parse_args()

    if shutil.which("pyinstaller") is None:
        try:
            import PyInstaller  # noqa: F401
        except ImportError:
            print("[!] PyInstaller kurulu değil. Kurmak için: pip install pyinstaller")
            sys.exit(1)

    build_all = not (args.console or args.cli)
    if build_all or args.console:
        _build_target("terminal_app.py", "DIOSINT-Console")
    if build_all or args.cli:
        _build_target("main.py", "DIOSINT-CLI")


if __name__ == "__main__":
    main()
