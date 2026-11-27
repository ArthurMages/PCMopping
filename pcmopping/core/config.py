"""
PCMopping - Gestionnaire de configuration persistante, sauvegardes et historique
Stocke les préférences dans %APPDATA%/PCMopping/config.json.
"""

import json
import os
import tempfile
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Dict, List, TYPE_CHECKING

if TYPE_CHECKING:
    from pcmopping.core.enterprise_policy import ManagedPolicy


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


def get_backup_dir() -> str:
    bdir = os.path.join(get_config_dir(), "backups")
    os.makedirs(bdir, exist_ok=True)
    return bdir


DEFAULT_ENABLED_CATEGORIES: Dict[str, bool] = {
    "ghost_shortcuts": True,
    "ghost_incomplete": True,
    "empty_files": True,
    "empty_dirs": True,
    "orphan_prefetch": True,
    "app_remnants": True,
    "system_temp": True,
    "browser_cache": True,
    "browser_history": False,
    "browser_cookies": False,
    "browser_sessions": False,
    "app_caches": True,
    "uwp_cache": True,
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
    "delivery_optimization": True,
    "windows_old": True,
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
    detect_app_remnants: bool = True
    use_trash: bool = True
    auto_backup_registry: bool = True
    secure_wipe_passes: int = 3
    scan_max_depth: int = 12
    quarantine_retention_days: int = 90
    audit_retention_days: int = 90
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
            if not isinstance(raw, dict):
                return cls()

            enabled = dict(DEFAULT_ENABLED_CATEGORIES)
            raw_cats = raw.get("enabled_categories")
            if isinstance(raw_cats, dict):
                for k, v in raw_cats.items():
                    if isinstance(k, str):
                        enabled[k] = bool(v)

            raw_excl = raw.get("excluded_paths")
            excl = [str(p) for p in raw_excl if isinstance(p, str) and p.strip()] if isinstance(raw_excl, list) else []

            raw_hist = raw.get("history")
            hist = [h for h in raw_hist if isinstance(h, dict)][:150] if isinstance(raw_hist, list) else []

            return cls(
                unused_days=max(7, int(raw.get("unused_days", 180))),
                large_file_mb=max(10, int(raw.get("large_file_mb", 100))),
                old_installer_days=max(1, int(raw.get("old_installer_days", 30))),
                detect_duplicates=bool(raw.get("detect_duplicates", True)),
                detect_empty_dirs=bool(raw.get("detect_empty_dirs", True)),
                detect_app_remnants=bool(raw.get("detect_app_remnants", True)),
                use_trash=bool(raw.get("use_trash", True)),
                auto_backup_registry=bool(raw.get("auto_backup_registry", True)),
                secure_wipe_passes=max(1, min(35, int(raw.get("secure_wipe_passes", 3)))),
                scan_max_depth=max(2, min(32, int(raw.get("scan_max_depth", 12)))),
                quarantine_retention_days=max(1, min(365, int(raw.get("quarantine_retention_days", 90)))),
                audit_retention_days=max(1, min(365, int(raw.get("audit_retention_days", 90)))),
                enabled_categories=enabled,
                excluded_paths=excl,
                history=hist,
            )
        except Exception:
            return cls()

    def save(self) -> None:
        cfg_dir = get_config_dir()
        cfg_path = os.path.join(cfg_dir, "config.json")
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix=".config-", suffix=".tmp", dir=cfg_dir)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(asdict(self), f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, cfg_path)
        except OSError:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def is_category_enabled(self, cat_id: str) -> bool:
        policy = getattr(self, "_managed_policy", None)
        return (
            self.enabled_categories.get(cat_id, True)
            and (policy is None or cat_id not in policy.disabled_categories)
        )

    def set_managed_policy(self, policy: "ManagedPolicy") -> None:
        self._managed_policy = policy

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
        action_type: str,
        deleted_count: int,
        freed_bytes: int,
        error_count: int = 0,
        detail: str = "",
    ) -> None:
        entry = {
            "timestamp": datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
            "action_type": action_type,
            "deleted_count": deleted_count,
            "freed_bytes": freed_bytes,
            "error_count": error_count,
            "detail": detail,
        }
        self.history.insert(0, entry)
        self.history = self.history[:150]
        self.save()
