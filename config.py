"""
PCMopping - Gestionnaire de configuration persistante et d'historique
Stocke les préférences utilisateur, exclusions et historique dans %APPDATA%/PCMopping/config.json.
"""

import json
import os
import sys
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Dict, List


def get_config_dir() -> str:
    candidates = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(os.path.join(appdata, "PCMopping"))
    candidates.append(os.path.join(os.path.expanduser("~"), ".pcmopping"))
    candidates.append(os.path.join(tempfile.gettempdir(), "PCMopping"))

    for path in candidates:
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, ".write_test")
            with open(probe, "w", encoding="utf-8") as f:
                f.write("ok")
            os.remove(probe)
            return path
        except OSError:
            continue
    return tempfile.gettempdir()


DEFAULT_ENABLED_CATEGORIES: Dict[str, bool] = {
    "ghost_shortcuts": True,
    "ghost_incomplete": True,
    "empty_dirs": True,
    "system_temp": True,
    "browser_cache": True,
    "log_files": True,
    "crash_dumps": True,
    "thumbnails": True,
    "package_cache": True,
    "backup_files": True,
    "installer_cache": True,
    "unused_files": True,
    "duplicate_files": True,
    "large_files": True,
    "prefetch": True,
    "windows_update": True,
    "recent_links": False,
}


@dataclass
class AppConfig:
    """Configuration persistante de PCMopping."""

    unused_days: int = 180
    large_file_mb: int = 100
    old_installer_days: int = 30
    detect_duplicates: bool = True
    detect_empty_dirs: bool = True
    use_trash: bool = True
    scan_max_depth: int = 12
    enabled_categories: Dict[str, bool] = field(
        default_factory=lambda: dict(DEFAULT_ENABLED_CATEGORIES)
    )
    excluded_paths: List[str] = field(default_factory=list)
    history: List[dict] = field(default_factory=list)

    @classmethod
    def load(cls) -> "AppConfig":
        cfg_path = os.path.join(get_config_dir(), "config.json")
        if not os.path.exists(cfg_path):
            cfg = cls()
            cfg.save()
            return cfg
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            enabled = dict(DEFAULT_ENABLED_CATEGORIES)
            enabled.update(raw.get("enabled_categories", {}))
            return cls(
                unused_days=max(7, int(raw.get("unused_days", 180))),
                large_file_mb=max(10, int(raw.get("large_file_mb", 100))),
                old_installer_days=max(1, int(raw.get("old_installer_days", 30))),
                detect_duplicates=bool(raw.get("detect_duplicates", True)),
                detect_empty_dirs=bool(raw.get("detect_empty_dirs", True)),
                use_trash=bool(raw.get("use_trash", True)),
                scan_max_depth=max(2, int(raw.get("scan_max_depth", 12))),
                enabled_categories=enabled,
                excluded_paths=list(raw.get("excluded_paths", [])),
                history=list(raw.get("history", []))[:100],
            )
        except Exception:
            return cls()

    def save(self) -> None:
        cfg_path = os.path.join(get_config_dir(), "config.json")
        try:
            with open(cfg_path, "w", encoding="utf-8") as f:
                json.dump(asdict(self), f, ensure_ascii=False, indent=2)
        except OSError:
            pass

    def is_category_enabled(self, cat_id: str) -> bool:
        return self.enabled_categories.get(cat_id, True)

    def add_exclusion(self, path: str) -> bool:
        norm = os.path.normcase(os.path.normpath(path))
        existing = {os.path.normcase(os.path.normpath(p)) for p in self.excluded_paths}
        if norm not in existing:
            self.excluded_paths.append(os.path.normpath(path))
            self.save()
            return True
        return False

    def remove_exclusion(self, path: str) -> None:
        norm = os.path.normcase(os.path.normpath(path))
        self.excluded_paths = [
            p for p in self.excluded_paths if os.path.normcase(os.path.normpath(p)) != norm
        ]
        self.save()

    def add_history_entry(
        self,
        scan_mode: str,
        deleted_count: int,
        freed_bytes: int,
        error_count: int,
        used_trash: bool,
    ) -> None:
        entry = {
            "timestamp": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            "scan_mode": scan_mode,
            "deleted_count": deleted_count,
            "freed_bytes": freed_bytes,
            "error_count": error_count,
            "used_trash": used_trash,
        }
        self.history.insert(0, entry)
        self.history = self.history[:100]
        self.save()
