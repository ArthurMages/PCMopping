"""
Modules cœur de PCMopping (analyse fichiers, disque, registre, raccourcis, outils système).
"""

from pcmopping.core.ai_advisor import AdviceVerdict, FileAdvice, advise_file
from pcmopping.core.audit import (
    AuditLogError,
    AuditRecordAfterOperationError,
    audited_operation,
    read_recent_audit_events,
)
from pcmopping.core.cleanup import CleanupError, CleanupResult, clean_detected_item
from pcmopping.core.config import DEFAULT_ENABLED_CATEGORIES, AppConfig, get_backup_dir, get_config_dir
from pcmopping.core.disk_analyzer import TYPE_GROUPS, DiskAnalyzer, FolderNode, LargeDiskFile
from pcmopping.core.enterprise_policy import ManagedPolicy, PolicyConfigurationError, load_managed_policy
from pcmopping.core.installer_ops import (
    InstallResult,
    install_pcmopping,
    uninstall_pcmopping,
    validate_install_dir,
)
from pcmopping.core.lnk_parser import is_broken_shortcut, resolve_lnk_target
from pcmopping.core.quarantine import (
    QuarantinedItem,
    QuarantineError,
    expire_quarantined_items,
    list_quarantined_items,
    purge_quarantined_item,
    restore_quarantined_item,
)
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
from pcmopping.core.shortcuts import create_shortcut
from pcmopping.core.system_tools import (
    get_system_specs,
    is_admin,
    parse_uninstall_command,
    shred_path,
    wipe_free_space,
)

__all__ = [
    "AdviceVerdict",
    "AppConfig",
    "AuditLogError",
    "AuditRecordAfterOperationError",
    "CATEGORIES",
    "CATEGORY_MAP",
    "CategoryMeta",
    "CleanupError",
    "CleanupResult",
    "DEFAULT_ENABLED_CATEGORIES",
    "DetectedFile",
    "DiskAnalyzer",
    "FileAdvice",
    "FolderNode",
    "InstallResult",
    "LargeDiskFile",
    "ManagedPolicy",
    "PolicyConfigurationError",
    "QuarantineError",
    "QuarantinedItem",
    "RegistryCleaner",
    "RegistryIssue",
    "Scanner",
    "TYPE_GROUPS",
    "advise_file",
    "audited_operation",
    "clean_detected_item",
    "create_shortcut",
    "empty_recycle_bin",
    "expire_quarantined_items",
    "get_backup_dir",
    "get_config_dir",
    "get_local_drives",
    "get_recycle_bin_info",
    "get_system_specs",
    "human_size",
    "install_pcmopping",
    "is_admin",
    "is_broken_shortcut",
    "list_quarantined_items",
    "load_managed_policy",
    "parse_uninstall_command",
    "purge_quarantined_item",
    "read_recent_audit_events",
    "resolve_lnk_target",
    "restore_quarantined_item",
    "shred_path",
    "uninstall_pcmopping",
    "validate_install_dir",
    "wipe_free_space",
]
