"""
Modules cœur de PCMopping (analyse fichiers, disque, registre, raccourcis, outils système).
"""

from pcmopping.core.config import AppConfig, get_backup_dir, get_config_dir
from pcmopping.core.disk_analyzer import TYPE_GROUPS, DiskAnalyzer, FolderNode, LargeDiskFile
from pcmopping.core.lnk_parser import is_broken_shortcut, resolve_lnk_target
from pcmopping.core.registry_cleaner import RegistryCleaner, RegistryIssue
from pcmopping.core.scanner import (
    CATEGORIES,
    CATEGORY_MAP,
    CategoryMeta,
    DetectedFile,
    Scanner,
    empty_recycle_bin,
    get_local_drives,
    get_recycle_bin_info,
    human_size,
)

__all__ = [
    "AppConfig",
    "CATEGORIES",
    "CATEGORY_MAP",
    "CategoryMeta",
    "DetectedFile",
    "DiskAnalyzer",
    "FolderNode",
    "LargeDiskFile",
    "RegistryCleaner",
    "RegistryIssue",
    "Scanner",
    "TYPE_GROUPS",
    "empty_recycle_bin",
    "get_backup_dir",
    "get_config_dir",
    "get_local_drives",
    "get_recycle_bin_info",
    "human_size",
    "is_broken_shortcut",
    "resolve_lnk_target",
]
