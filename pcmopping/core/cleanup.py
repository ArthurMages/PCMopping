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


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def protect_last_copies(items: "list[DetectedFile]") -> tuple["list[DetectedFile]", list[str]]:
    """Retire d'un lot les doublons dont l'original ne survivrait pas au nettoyage.

    Un doublon n'est supprimable que si son original reste sur le disque. Si l'original est
    lui-même dans le lot (par ex. coché comme « inutilisé » ou « gros fichier »), a disparu,
    ou a changé de taille depuis l'analyse, le doublon est conservé : c'est peut-être la
    dernière copie du contenu.
    """
    selected = {_norm(it.path) for it in items}
    kept: list[DetectedFile] = []
    skipped: list[str] = []
    for it in items:
        if it.category_id == "duplicate_files":
            original = it.extra or ""
            reason = ""
            if not original:
                reason = "original inconnu"
            elif _norm(original) in selected:
                reason = "l'original est aussi sélectionné"
            else:
                try:
                    if os.path.getsize(original) != it.size:
                        reason = "l'original a été modifié depuis l'analyse"
                except OSError:
                    reason = "l'original n'existe plus"
            if reason:
                skipped.append(f"{os.path.basename(it.path)} : conservé (dernière copie — {reason})")
                continue
        kept.append(it)
    return kept, skipped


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
    if item.category_id == "duplicate_files":
        # Dernière vérification juste avant l'action (l'original a pu être supprimé entre-temps)
        original = item.extra or ""
        try:
            original_ok = bool(original) and _norm(original) != _norm(item.path) and os.path.getsize(original) == item.size
        except OSError:
            original_ok = False
        if not original_ok:
            raise CleanupError("Doublon conservé : son original est introuvable ou a changé.")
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
