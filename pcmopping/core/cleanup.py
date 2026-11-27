"""Policy-checked file cleanup shared by the GUI and scheduled CLI mode."""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from typing import TYPE_CHECKING, Callable

from pcmopping.core.audit import audited_operation
from pcmopping.core.enterprise_policy import ManagedPolicy
from pcmopping.core.quarantine import QuarantinedItem, quarantine_item
from pcmopping.core.system_tools import shred_path

if TYPE_CHECKING:
    from pcmopping.core.scanner import DetectedFile


class CleanupError(RuntimeError):
    """Raised when a requested cleanup operation cannot complete safely."""


@dataclass(frozen=True, slots=True)
class CleanupResult:
    bytes_freed: int
    quarantined_item: QuarantinedItem | None = None


def clean_detected_item(
    item: "DetectedFile",
    mode: str,
    policy: ManagedPolicy,
    *,
    retention_days: int,
    send_to_trash: Callable[[str], None] | None = None,
) -> CleanupResult:
    policy.check_deletion_mode(mode)
    if not os.path.lexists(item.path):
        raise FileNotFoundError(item.path)
    if mode == "quarantine":
        quarantined = quarantine_item(item, retention_days=retention_days)
        return CleanupResult(bytes_freed=0, quarantined_item=quarantined)

    def perform() -> int:
        path = os.path.normpath(item.path)
        if mode == "trash":
            if send_to_trash is None:
                raise CleanupError("L'envoi vers la Corbeille est indisponible sur cette installation.")
            send_to_trash(path)
            return 0
        if mode in {"shred1", "shred3", "shred7"}:
            passes = {"shred1": 1, "shred3": 3, "shred7": 7}[mode]
            deleted, freed, errors = shred_path(path, passes=passes)
            if errors:
                raise CleanupError("; ".join(errors[:5]))
            if deleted == 0 and item.size > 0:
                raise CleanupError("Aucun fichier n'a pu être broyé.")
            return freed
        if mode != "permanent":
            raise CleanupError(f"Mode de nettoyage inconnu : {mode}")

        if os.path.islink(path) or not os.path.isdir(path):
            os.remove(path)
        elif item.category_id == "empty_dirs":
            os.rmdir(path)
        else:
            shutil.rmtree(path)
        return max(0, int(item.size))

    freed = audited_operation(
        f"cleanup_{mode}",
        item.path,
        perform,
        category=item.category_id,
        risk=item.risk,
        size_bytes=item.size,
    )
    return CleanupResult(bytes_freed=freed)
