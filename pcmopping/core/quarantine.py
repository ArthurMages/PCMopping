"""Same-volume quarantine with a local manifest and explicit restore/purge operations."""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING

from pcmopping.core.audit import audited_operation
from pcmopping.core.enterprise_policy import ManagedPolicy, PolicyConfigurationError, load_managed_policy

if TYPE_CHECKING:
    from pcmopping.core.scanner import DetectedFile

_QUARANTINE_DIR_NAME = ".PCMoppingQuarantine"
_SCHEMA_VERSION = 1


class QuarantineError(RuntimeError):
    """Raised when quarantine data cannot be safely moved, restored, or purged."""


@dataclass(frozen=True, slots=True)
class QuarantinedItem:
    item_id: str
    original_path: str
    category_id: str
    risk: str
    size: int
    quarantined_at: str
    expires_at: str
    state: str

    @property
    def filename(self) -> str:
        return os.path.basename(self.original_path) or self.original_path

    @property
    def payload_path(self) -> str:
        parent = os.path.dirname(self.original_path)
        return os.path.join(parent, _QUARANTINE_DIR_NAME, self.item_id, self.filename)


def quarantine_directory() -> str:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        local_app_data = os.path.join(os.path.expanduser("~"), "AppData", "Local")
    if not local_app_data or local_app_data == os.path.join("AppData", "Local"):
        raise QuarantineError("Le dossier local de PCMopping est introuvable.")
    directory = os.path.join(local_app_data, "PCMopping", "Quarantine", "metadata")
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        raise QuarantineError(f"Impossible de créer le catalogue de quarantaine : {exc}") from exc
    _ensure_no_reparse_components(directory)
    return directory


def quarantine_item(item: "DetectedFile", retention_days: int = 90) -> QuarantinedItem:
    if not 1 <= retention_days <= 365:
        raise ValueError("La rétention de quarantaine doit être comprise entre 1 et 365 jours.")
    source = os.path.abspath(os.path.normpath(item.path))
    if not os.path.lexists(source):
        raise FileNotFoundError(source)
    parent = os.path.dirname(source)
    name = os.path.basename(source)
    if not parent or not name:
        raise QuarantineError("Les racines de lecteurs et les chemins sans nom ne peuvent pas être mis en quarantaine.")
    if _has_quarantine_component(source):
        raise QuarantineError("Un élément déjà en quarantaine ne peut pas être remis en quarantaine.")
    _ensure_no_reparse_components(os.path.dirname(source))

    item_id = uuid.uuid4().hex
    now = datetime.now(timezone.utc)
    record = QuarantinedItem(
        item_id=item_id,
        original_path=source,
        category_id=str(item.category_id),
        risk=str(item.risk),
        size=max(0, int(item.size)),
        quarantined_at=now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        expires_at=(now + timedelta(days=retention_days)).isoformat(timespec="seconds").replace("+00:00", "Z"),
        state="moving",
    )
    manifest_path = _manifest_path(item_id)
    container = os.path.join(parent, _QUARANTINE_DIR_NAME)
    item_directory = os.path.join(container, item_id)
    payload = record.payload_path

    def move_to_quarantine() -> QuarantinedItem:
        if os.path.lexists(container) and (_is_reparse_point(container) or not os.path.isdir(container)):
            raise QuarantineError(f"Le dossier de quarantaine réservé n'est pas sûr : {container}")
        os.makedirs(container, exist_ok=True)
        _ensure_no_reparse_components(item_directory)
        os.mkdir(item_directory)
        try:
            _write_manifest(record, manifest_path)
            os.rename(source, payload)
            quarantined = QuarantinedItem(**{**asdict(record), "state": "quarantined"})
            _write_manifest(quarantined, manifest_path)
            return quarantined
        except (OSError, QuarantineError) as exc:
            if os.path.lexists(payload) and not os.path.lexists(source):
                try:
                    os.rename(payload, source)
                except OSError as rollback_error:
                    raise QuarantineError(
                        f"Le déplacement a échoué et le retour à l'emplacement initial est impossible. "
                        f"Récupérez l'élément ici : {payload} ({rollback_error})"
                    ) from exc
            _remove_empty_dir(item_directory)
            _remove_manifest(manifest_path)
            raise QuarantineError(f"Impossible de mettre l'élément en quarantaine : {exc}") from exc

    return audited_operation(
        "quarantine",
        source,
        move_to_quarantine,
        category=record.category_id,
        risk=record.risk,
        size_bytes=record.size,
        details=f"rétention={retention_days} jours",
    )


def list_quarantined_items() -> list[QuarantinedItem]:
    directory = quarantine_directory()
    try:
        names = sorted(name for name in os.listdir(directory) if name.endswith(".json"))
    except OSError as exc:
        raise QuarantineError(f"Impossible de lire le catalogue de quarantaine : {exc}") from exc

    items: list[QuarantinedItem] = []
    for name in names:
        path = os.path.join(directory, name)
        try:
            with open(path, "r", encoding="utf-8") as stream:
                raw = json.load(stream)
            item = _parse_record(raw)
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise QuarantineError(f"Entrée de quarantaine invalide ({name}) : {exc}") from exc

        if os.path.splitext(name)[0] != item.item_id:
            raise QuarantineError(f"Identifiant de manifeste incohérent ({name}).")
        if item.state == "moving":
            if os.path.lexists(item.payload_path) and not os.path.lexists(item.original_path):
                item = QuarantinedItem(**{**asdict(item), "state": "quarantined"})
                _write_manifest(item, path)
            elif os.path.lexists(item.original_path) and not os.path.lexists(item.payload_path):
                _remove_manifest(path)
                continue
            else:
                raise QuarantineError(f"État de déplacement ambigu pour {item.filename}.")
        elif not os.path.lexists(item.payload_path) and os.path.lexists(item.original_path):
            _remove_manifest(path)
            continue
        elif not os.path.lexists(item.payload_path):
            raise QuarantineError(f"Contenu de quarantaine manquant pour {item.filename}.")
        items.append(item)
    return sorted(items, key=lambda item: item.quarantined_at, reverse=True)


def restore_quarantined_item(item_id: str) -> str:
    record = _get_item(item_id)
    source = record.payload_path
    destination = record.original_path
    _validate_record_paths(record)
    if not os.path.lexists(source):
        raise QuarantineError(f"Le contenu en quarantaine est introuvable : {source}")
    if os.path.lexists(destination):
        raise FileExistsError(f"La destination existe déjà ; aucun fichier n'a été remplacé : {destination}")
    if not os.path.isdir(os.path.dirname(destination)):
        raise QuarantineError("Le dossier d'origine n'existe plus ; la restauration automatique est impossible.")

    def restore() -> str:
        # Windows os.rename fails atomically if another file appears at the destination.
        os.rename(source, destination)
        _remove_manifest(_manifest_path(record.item_id))
        _remove_empty_dir(os.path.dirname(source))
        _remove_empty_dir(os.path.dirname(os.path.dirname(source)))
        return destination

    return audited_operation(
        "quarantine_restore",
        destination,
        restore,
        category=record.category_id,
        risk=record.risk,
        size_bytes=record.size,
        details=f"source={source}",
    )


def purge_quarantined_item(
    item_id: str,
    *,
    expired: bool = False,
    policy: ManagedPolicy | None = None,
) -> None:
    active_policy = policy or load_managed_policy()
    active_policy.check_quarantine_purge(expired=expired)
    record = _get_item(item_id)
    payload = record.payload_path
    _validate_record_paths(record)
    if not os.path.lexists(payload):
        raise QuarantineError(f"Le contenu de quarantaine est introuvable : {payload}")

    def purge() -> None:
        if _is_reparse_point(payload):
            if os.path.isdir(payload):
                os.rmdir(payload)
            else:
                os.unlink(payload)
        elif not os.path.isdir(payload):
            os.unlink(payload)
        else:
            shutil.rmtree(payload)
        _remove_manifest(_manifest_path(record.item_id))
        _remove_empty_dir(os.path.dirname(payload))
        _remove_empty_dir(os.path.dirname(os.path.dirname(payload)))

    action = "quarantine_expire" if expired else "quarantine_purge"
    audited_operation(
        action,
        record.original_path,
        purge,
        category=record.category_id,
        risk=record.risk,
        size_bytes=record.size,
        details=f"contenu={payload}",
    )


def expire_quarantined_items(
    retention_days: int,
    *,
    now: datetime | None = None,
    policy: ManagedPolicy | None = None,
) -> tuple[int, list[str]]:
    if not 1 <= retention_days <= 365:
        raise ValueError("La rétention de quarantaine doit être comprise entre 1 et 365 jours.")
    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=timezone.utc)
    expired_count = 0
    errors: list[str] = []
    active_policy = policy or load_managed_policy()
    for item in list_quarantined_items():
        try:
            quarantined_at = datetime.fromisoformat(item.quarantined_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise QuarantineError(f"Date de quarantaine invalide pour {item.filename}.") from exc
        if quarantined_at.tzinfo is None:
            quarantined_at = quarantined_at.replace(tzinfo=timezone.utc)
        expires_at = quarantined_at + timedelta(days=retention_days)
        serialized_expiry = expires_at.isoformat(timespec="seconds").replace("+00:00", "Z")
        if item.expires_at != serialized_expiry:
            item = QuarantinedItem(**{**asdict(item), "expires_at": serialized_expiry})
            _write_manifest(item, _manifest_path(item.item_id))
        if expires_at > current_time:
            continue
        try:
            purge_quarantined_item(item.item_id, expired=True, policy=active_policy)
        except (OSError, PolicyConfigurationError, QuarantineError, RuntimeError) as exc:
            errors.append(f"{item.filename} : {exc}")
        else:
            expired_count += 1
    return expired_count, errors


def _manifest_path(item_id: str) -> str:
    try:
        normalized_id = uuid.UUID(hex=item_id).hex
    except ValueError as exc:
        raise QuarantineError("Identifiant de quarantaine invalide.") from exc
    return os.path.join(quarantine_directory(), f"{normalized_id}.json")


def _write_manifest(item: QuarantinedItem, path: str) -> None:
    payload = {"schema_version": _SCHEMA_VERSION, **asdict(item)}
    directory = os.path.dirname(path)
    try:
        fd, temp_path = tempfile.mkstemp(prefix=".quarantine-", suffix=".tmp", dir=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
    except OSError as exc:
        if "temp_path" in locals() and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
        raise QuarantineError(f"Impossible d'enregistrer l'entrée de quarantaine : {exc}") from exc


def _parse_record(raw: object) -> QuarantinedItem:
    if not isinstance(raw, dict) or raw.get("schema_version") != _SCHEMA_VERSION:
        raise ValueError("version de manifeste inconnue")
    item_id = uuid.UUID(hex=str(raw["item_id"])).hex
    original_path = raw["original_path"]
    if not isinstance(original_path, str) or not os.path.isabs(original_path):
        raise ValueError("chemin d'origine invalide")
    original_path = os.path.abspath(os.path.normpath(original_path))
    if not os.path.basename(original_path) or _has_quarantine_component(original_path):
        raise ValueError("chemin d'origine invalide ou situé dans la quarantaine")
    state = raw["state"]
    if state not in {"moving", "quarantined"}:
        raise ValueError("état de quarantaine invalide")
    return QuarantinedItem(
        item_id=item_id,
        original_path=original_path,
        category_id=str(raw["category_id"]),
        risk=str(raw["risk"]),
        size=max(0, int(raw["size"])),
        quarantined_at=str(raw["quarantined_at"]),
        expires_at=str(raw["expires_at"]),
        state=state,
    )


def _get_item(item_id: str) -> QuarantinedItem:
    normalized_id = uuid.UUID(hex=item_id).hex
    manifest_path = _manifest_path(normalized_id)
    try:
        with open(manifest_path, "r", encoding="utf-8") as stream:
            item = _parse_record(json.load(stream))
        if item.item_id != normalized_id:
            raise QuarantineError("L'identifiant de l'entrée ne correspond pas à son manifeste.")
        return item
    except FileNotFoundError as exc:
        raise QuarantineError("Cet élément de quarantaine n'existe plus.") from exc
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise QuarantineError(f"Impossible de lire le manifeste de quarantaine : {exc}") from exc


def _remove_manifest(path: str) -> None:
    try:
        os.remove(path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise QuarantineError(f"Impossible de mettre à jour le catalogue de quarantaine : {exc}") from exc


def _remove_empty_dir(path: str) -> None:
    try:
        os.rmdir(path)
    except FileNotFoundError:
        return
    except OSError:
        return


def _has_quarantine_component(path: str) -> bool:
    normalized = os.path.normpath(path)
    return any(part.casefold() == _QUARANTINE_DIR_NAME.casefold() for part in normalized.split(os.sep))


def _is_reparse_point(path: str) -> bool:
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise QuarantineError(f"Impossible de vérifier le chemin de quarantaine {path} : {exc}") from exc

    reparse_attribute = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & reparse_attribute:
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if callable(is_junction):
        try:
            return bool(is_junction(path))
        except OSError as exc:
            raise QuarantineError(f"Impossible de vérifier le chemin de quarantaine {path} : {exc}") from exc
    return False


def _ensure_no_reparse_components(path: str) -> None:
    absolute = os.path.abspath(os.path.normpath(path))
    drive, tail = os.path.splitdrive(absolute)
    current = drive + os.sep if drive else os.sep
    for component in tail.split(os.sep):
        if not component:
            continue
        current = os.path.join(current, component)
        if _is_reparse_point(current):
            raise QuarantineError(f"Les jonctions et liens ne sont pas acceptés dans un chemin de quarantaine : {current}")


def _validate_record_paths(record: QuarantinedItem) -> None:
    # Manifests live in the user's profile and can be edited. Never follow a
    # junction from that metadata when running with elevated privileges.
    _ensure_no_reparse_components(os.path.dirname(record.original_path))
    _ensure_no_reparse_components(os.path.dirname(record.payload_path))
