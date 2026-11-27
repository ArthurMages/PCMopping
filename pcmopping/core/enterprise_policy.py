"""Read-only machine policies stored in the standard Windows Policies registry hive."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

POLICY_REGISTRY_PATH = r"Software\Policies\PCMopping"


class PolicyConfigurationError(RuntimeError):
    """Raised when a managed policy exists but is invalid or unreadable."""


@dataclass(frozen=True, slots=True)
class ManagedPolicy:
    require_quarantine: bool = False
    disable_permanent_delete: bool = False
    disable_secure_wipe: bool = False
    disable_auto_clean: bool = False
    disable_registry_cleaning: bool = False
    quarantine_retention_days: int | None = None
    audit_retention_days: int | None = None
    disabled_categories: frozenset[str] = field(default_factory=frozenset)
    configured: bool = False

    @classmethod
    def fail_closed(cls) -> "ManagedPolicy":
        return cls(
            require_quarantine=True,
            disable_permanent_delete=True,
            disable_secure_wipe=True,
            disable_auto_clean=True,
            disable_registry_cleaning=True,
            configured=True,
        )

    def check_deletion_mode(self, mode: str) -> None:
        if self.require_quarantine and mode != "quarantine":
            raise PolicyConfigurationError("Les paramètres système de ce poste imposent la mise en quarantaine.")
        if self.disable_permanent_delete and mode == "permanent":
            raise PolicyConfigurationError("La suppression définitive est désactivée par les paramètres système de ce poste.")
        if self.disable_secure_wipe and mode in {"shred1", "shred3", "shred7", "free_space"}:
            raise PolicyConfigurationError("L'effacement sécurisé est désactivé par les paramètres système de ce poste.")

    def check_quarantine_purge(self, *, expired: bool = False) -> None:
        if self.disable_permanent_delete:
            raise PolicyConfigurationError("La purge définitive de la quarantaine est désactivée sur ce poste.")
        if not expired and self.require_quarantine:
            raise PolicyConfigurationError("La suppression définitive est désactivée sur ce poste.")


def load_managed_policy(valid_categories: set[str] | None = None) -> ManagedPolicy:
    if os.name != "nt":
        return ManagedPolicy()

    import winreg

    try:
        key = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            POLICY_REGISTRY_PATH,
            0,
            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0),
        )
    except FileNotFoundError:
        return ManagedPolicy()
    except OSError as exc:
        raise PolicyConfigurationError(f"Impossible de lire la politique PCMopping : {exc}") from exc

    with key:
        values = {
            "RequireQuarantine": _read_dword(key, "RequireQuarantine", False),
            "DisablePermanentDelete": _read_dword(key, "DisablePermanentDelete", False),
            "DisableSecureWipe": _read_dword(key, "DisableSecureWipe", False),
            "DisableAutoClean": _read_dword(key, "DisableAutoClean", False),
            "DisableRegistryCleaning": _read_dword(key, "DisableRegistryCleaning", False),
        }
        retention = _read_dword_value(key, "QuarantineRetentionDays")
        if retention is not None and not 1 <= retention <= 365:
            raise PolicyConfigurationError("QuarantineRetentionDays doit être compris entre 1 et 365.")
        audit_retention = _read_dword_value(key, "AuditRetentionDays")
        if audit_retention is not None and not 1 <= audit_retention <= 365:
            raise PolicyConfigurationError("AuditRetentionDays doit être compris entre 1 et 365.")

        try:
            raw_categories, value_type = winreg.QueryValueEx(key, "DisabledCategories")
        except FileNotFoundError:
            raw_categories = []
            value_type = winreg.REG_MULTI_SZ
        if value_type != winreg.REG_MULTI_SZ or not isinstance(raw_categories, list):
            raise PolicyConfigurationError("DisabledCategories doit être une valeur REG_MULTI_SZ.")
        if any(not isinstance(category, str) or not category for category in raw_categories):
            raise PolicyConfigurationError("DisabledCategories contient un identifiant invalide.")
        disabled_categories = frozenset(raw_categories)
        if valid_categories is not None:
            unknown = disabled_categories - valid_categories
            if unknown:
                raise PolicyConfigurationError(
                    "La politique référence des catégories inconnues : " + ", ".join(sorted(unknown))
                )

    configured = any(values.values()) or retention is not None or audit_retention is not None or bool(disabled_categories)
    return ManagedPolicy(
        require_quarantine=values["RequireQuarantine"],
        disable_permanent_delete=values["DisablePermanentDelete"],
        disable_secure_wipe=values["DisableSecureWipe"],
        disable_auto_clean=values["DisableAutoClean"],
        disable_registry_cleaning=values["DisableRegistryCleaning"],
        quarantine_retention_days=retention,
        audit_retention_days=audit_retention,
        disabled_categories=disabled_categories,
        configured=configured,
    )


def _read_dword_value(key, name: str) -> int | None:
    import winreg

    try:
        value, value_type = winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None
    if value_type != winreg.REG_DWORD or type(value) is not int:
        raise PolicyConfigurationError(f"{name} doit être une valeur REG_DWORD.")
    return value


def _read_dword(key, name: str, default: bool) -> bool:
    value = _read_dword_value(key, name)
    if value is None:
        return default
    if value not in (0, 1):
        raise PolicyConfigurationError(f"{name} doit valoir 0 ou 1.")
    return bool(value)
