"""
core/plugin_manager.py — YAML Kural Yükleyici ve Dinamik Eklenti Keşfi
======================================================================
- rules/ dizinindeki YAML imza ve platform dosyalarını yükler ve doğrular.
- plugins/ dizinindeki özel Python OSINT eklentilerini çekirdeğe müdahale
  etmeden dinamik olarak keşfeder ve çalıştırır.
"""

from __future__ import annotations

import importlib.util
import inspect
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

import yaml

from config import PLUGINS_DIR, RULES_DIR, USERNAME_PLATFORMS


@dataclass
class PluginSpec:
    """Dinamik olarak keşfedilen bir DIOSINT eklentisinin üst verisi."""

    name: str
    description: str
    version: str
    target_type: str
    module_path: Path
    runner: Callable[..., Any]
    is_async: bool


class PluginManager:
    """YAML kural dosyalarını ve dinamik Python eklentilerini yönetir."""

    def __init__(
        self,
        rules_dir: Path | str = RULES_DIR,
        plugins_dir: Path | str = PLUGINS_DIR,
    ) -> None:
        self.rules_dir = Path(rules_dir)
        self.plugins_dir = Path(plugins_dir)
        self._platforms_cache: Optional[dict[str, dict[str, Any]]] = None
        self._tech_signatures_cache: Optional[dict[str, dict[str, Any]]] = None
        self._takeover_cache: Optional[dict[str, dict[str, Any]]] = None
        self._plugins: dict[str, PluginSpec] = {}

    def reload(self) -> None:
        """Önbelleğe alınmış kural ve eklentileri yeniden yükler."""
        self._platforms_cache = None
        self._tech_signatures_cache = None
        self._takeover_cache = None
        self._plugins = {}

    def _load_yaml_file(self, path: Path) -> dict[str, Any]:
        if not path.exists() or not path.is_file():
            return {}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def load_platforms(self) -> dict[str, dict[str, Any]]:
        """
        rules/platforms.yaml (ve rules/ içindeki ek *_platforms.yaml dosyaları)
        ile config.USERNAME_PLATFORMS sözlüğünü birleştirerek döndürür.
        """
        if self._platforms_cache is not None:
            return self._platforms_cache

        merged: dict[str, dict[str, Any]] = {
            name: dict(info) for name, info in USERNAME_PLATFORMS.items()
        }

        if self.rules_dir.exists():
            yaml_files = sorted(
                list(self.rules_dir.glob("platforms.yaml"))
                + list(self.rules_dir.glob("*_platforms.yaml"))
                + list(self.rules_dir.glob("*_platforms.yml"))
            )
            for yfile in yaml_files:
                data = self._load_yaml_file(yfile)
                platforms = data.get("platforms", {})
                if isinstance(platforms, dict):
                    for pname, pcfg in platforms.items():
                        if isinstance(pcfg, dict) and "url" in pcfg:
                            merged[pname] = {
                                "url": str(pcfg["url"]),
                                "cat": str(pcfg.get("cat", "Genel")),
                                "api_url": pcfg.get("api_url"),
                                "not_found_phrases": list(pcfg.get("not_found_phrases") or []),
                                "confidence_mode": str(pcfg.get("confidence_mode", "http_status_only")),
                            }

        self._platforms_cache = merged
        return merged

    def load_tech_signatures(self, fallback: Optional[dict[str, dict[str, Any]]] = None) -> dict[str, dict[str, Any]]:
        """rules/signatures.yaml (ve ek *_signatures.yaml dosyaları) teknoloji imzalarını yükler."""
        if self._tech_signatures_cache is not None:
            return self._tech_signatures_cache

        merged: dict[str, dict[str, Any]] = {
            k: dict(v) for k, v in (fallback or {}).items()
        }

        if self.rules_dir.exists():
            yaml_files = sorted(
                list(self.rules_dir.glob("signatures.yaml"))
                + list(self.rules_dir.glob("*_signatures.yaml"))
                + list(self.rules_dir.glob("*_signatures.yml"))
            )
            for yfile in yaml_files:
                data = self._load_yaml_file(yfile)
                sigs = data.get("tech_signatures", {})
                if isinstance(sigs, dict):
                    for name, cfg in sigs.items():
                        if isinstance(cfg, dict) and isinstance(cfg.get("patterns"), list):
                            merged[name] = {
                                "cat": str(cfg.get("cat", "Genel")),
                                "patterns": [str(p) for p in cfg["patterns"]],
                            }

        self._tech_signatures_cache = merged
        return merged

    def load_takeover_fingerprints(self) -> dict[str, dict[str, Any]]:
        """Pasif CNAME dangling / subdomain takeover parmak izlerini yükler."""
        if self._takeover_cache is not None:
            return self._takeover_cache

        merged: dict[str, dict[str, Any]] = {}
        if self.rules_dir.exists():
            yaml_files = sorted(
                list(self.rules_dir.glob("signatures.yaml"))
                + list(self.rules_dir.glob("*_takeover*.yaml"))
                + list(self.rules_dir.glob("*_signatures.yaml"))
            )
            seen: set[Path] = set()
            for yfile in yaml_files:
                if yfile in seen:
                    continue
                seen.add(yfile)
                data = self._load_yaml_file(yfile)
                fps = data.get("cname_takeover_fingerprints", {})
                if isinstance(fps, dict):
                    for provider, cfg in fps.items():
                        if isinstance(cfg, dict) and isinstance(cfg.get("cname_patterns"), list):
                            merged[provider] = {
                                "cname_patterns": [str(p) for p in cfg["cname_patterns"]],
                                "risk": str(cfg.get("risk", "medium")),
                                "notes": str(cfg.get("notes", "")),
                            }

        self._takeover_cache = merged
        return merged

    def discover_plugins(self) -> dict[str, PluginSpec]:
        """
        plugins/ dizinindeki .py eklentilerini dinamik olarak keşfeder.
        Geçerli bir eklenti PLUGIN_META (dict) ve run(target, **kwargs) fonksiyonu
        sağlamalıdır.
        """
        self._plugins = {}
        if not self.plugins_dir.exists() or not self.plugins_dir.is_dir():
            return self._plugins

        for py_file in sorted(self.plugins_dir.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            try:
                spec = importlib.util.spec_from_file_location(f"diosint_plugin_{py_file.stem}", py_file)
                if spec is None or spec.loader is None:
                    continue
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)

                meta = getattr(mod, "PLUGIN_META", None)
                runner = getattr(mod, "run", None)
                if not isinstance(meta, dict) or not callable(runner):
                    continue

                plugin_name = str(meta.get("name", py_file.stem)).strip()
                self._plugins[plugin_name] = PluginSpec(
                    name=plugin_name,
                    description=str(meta.get("description", "Özel DIOSINT eklentisi")),
                    version=str(meta.get("version", "1.0.0")),
                    target_type=str(meta.get("target_type", "domain")),
                    module_path=py_file,
                    runner=runner,
                    is_async=inspect.iscoroutinefunction(runner),
                )
            except Exception:
                # Hatalı bir eklenti çekirdeği düşürmez
                continue

        return self._plugins

    async def run_plugin(self, name: str, target: str, **kwargs: Any) -> Any:
        """Keşfedilen bir eklentiyi adıyla çalıştırır (sync veya async)."""
        if not self._plugins:
            self.discover_plugins()
        if name not in self._plugins:
            raise KeyError(f"Eklenti bulunamadı: {name}")
        plugin = self._plugins[name]
        if plugin.is_async:
            return await plugin.runner(target, **kwargs)
        return plugin.runner(target, **kwargs)

    def summary(self) -> dict[str, Any]:
        """Yüklü kurallar ve eklentilerin özetini döndürür."""
        platforms = self.load_platforms()
        sigs = self.load_tech_signatures()
        takeovers = self.load_takeover_fingerprints()
        plugins = self.discover_plugins()
        return {
            "rules_dir": str(self.rules_dir),
            "plugins_dir": str(self.plugins_dir),
            "platforms_count": len(platforms),
            "tech_signatures_count": len(sigs),
            "takeover_fingerprints_count": len(takeovers),
            "plugins": [
                {
                    "name": p.name,
                    "version": p.version,
                    "target_type": p.target_type,
                    "description": p.description,
                    "path": str(p.module_path),
                    "is_async": p.is_async,
                }
                for p in plugins.values()
            ],
        }


# Global eklenti ve kural yöneticisi
plugin_manager = PluginManager()
