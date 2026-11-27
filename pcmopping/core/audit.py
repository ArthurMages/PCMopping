"""Local, append-only audit events for PCMopping maintenance actions."""

from __future__ import annotations

import json
import os
import re
import uuid
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import BinaryIO, Callable, TypeVar


class AuditLogError(RuntimeError):
    """Raised when an audit event cannot be persisted."""


class AuditRecordAfterOperationError(AuditLogError):
    """An operation completed, but its final audit event could not be written."""

    operation_completed = True

    def __init__(self, message: str, operation_result: object | None = None):
        super().__init__(message)
        self.operation_result = operation_result


T = TypeVar("T")
_AUDIT_FILENAME = re.compile(r"audit-(\d{4}-\d{2}-\d{2})\.jsonl\Z")


def audit_directory() -> str:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        local_app_data = os.path.join(os.path.expanduser("~"), "AppData", "Local")
    if not local_app_data or local_app_data == os.path.join("AppData", "Local"):
        raise AuditLogError("Le dossier local de PCMopping est introuvable.")

    directory = os.path.join(local_app_data, "PCMopping", "Audit")
    try:
        os.makedirs(directory, exist_ok=True)
    except OSError as exc:
        raise AuditLogError(f"Impossible de créer le dossier d'audit local : {exc}") from exc
    return directory


def append_audit_event(
    action: str,
    result: str,
    *,
    operation_id: str | None = None,
    target_path: str | None = None,
    category: str | None = None,
    risk: str | None = None,
    size_bytes: int | None = None,
    details: str | None = None,
) -> str:
    now = datetime.now(timezone.utc)
    event_id = operation_id or uuid.uuid4().hex
    event = {
        "timestamp_utc": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "operation_id": event_id,
        "action": action,
        "result": result,
        "target_path": os.path.normpath(target_path) if target_path else None,
        "category": category,
        "risk": risk,
        "size_bytes": max(0, int(size_bytes)) if size_bytes is not None else None,
        "details": str(details)[:2_000] if details else None,
    }
    line = (json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
    directory = audit_directory()
    filename = f"audit-{now:%Y-%m-%d}.jsonl"
    lock_path = os.path.join(directory, ".audit.lock")

    try:
        with open(lock_path, "a+b") as lock_file:
            if os.fstat(lock_file.fileno()).st_size == 0:
                lock_file.write(b"\0")
                lock_file.flush()
            lock_file.seek(0)
            _lock_file(lock_file)
            try:
                with open(os.path.join(directory, filename), "ab") as stream:
                    stream.write(line)
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                _unlock_file(lock_file)
    except OSError as exc:
        raise AuditLogError(f"Impossible d'écrire le journal d'audit local : {exc}") from exc
    return event_id


def _lock_file(stream: BinaryIO) -> None:
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)


def _unlock_file(stream: BinaryIO) -> None:
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def audited_operation(
    action: str,
    target_path: str,
    operation: Callable[[], T],
    *,
    category: str | None = None,
    risk: str | None = None,
    size_bytes: int | None = None,
    details: str | None = None,
) -> T:
    operation_id = uuid.uuid4().hex
    append_audit_event(
        action,
        "started",
        operation_id=operation_id,
        target_path=target_path,
        category=category,
        risk=risk,
        size_bytes=size_bytes,
        details=details,
    )
    try:
        result = operation()
    except Exception as exc:
        try:
            append_audit_event(
                action,
                "failed",
                operation_id=operation_id,
                target_path=target_path,
                category=category,
                risk=risk,
                size_bytes=size_bytes,
                details=f"{type(exc).__name__}: {exc}",
            )
        except AuditLogError as audit_exc:
            raise AuditLogError(f"L'opération a échoué ({exc}) et son échec n'a pas pu être journalisé ({audit_exc}).") from exc
        raise

    try:
        append_audit_event(
            action,
            "succeeded",
            operation_id=operation_id,
            target_path=target_path,
            category=category,
            risk=risk,
            size_bytes=size_bytes,
            details=details,
        )
    except AuditLogError as exc:
        raise AuditRecordAfterOperationError(
            f"L'opération a réussi, mais son résultat n'a pas pu être inscrit dans le journal d'audit : {exc}",
            operation_result=result,
        ) from exc
    return result


def prune_audit_logs(retention_days: int, *, now: datetime | None = None) -> int:
    if not 1 <= retention_days <= 365:
        raise ValueError("La rétention d'audit doit être comprise entre 1 et 365 jours.")
    directory = audit_directory()
    cutoff = (now or datetime.now(timezone.utc)).date() - timedelta(days=retention_days)
    removed = 0
    try:
        names = os.listdir(directory)
    except OSError as exc:
        raise AuditLogError(f"Impossible de lire les journaux d'audit : {exc}") from exc

    for name in names:
        match = _AUDIT_FILENAME.fullmatch(name)
        if not match:
            continue
        try:
            log_date = datetime.strptime(match.group(1), "%Y-%m-%d").date()
        except ValueError:
            continue
        if log_date < cutoff:
            try:
                os.remove(os.path.join(directory, name))
            except OSError as exc:
                raise AuditLogError(f"Impossible de supprimer le journal expiré {name} : {exc}") from exc
            removed += 1
    return removed


def read_recent_audit_events(limit: int = 200) -> list[dict[str, object]]:
    if limit < 1:
        raise ValueError("La limite d'événements doit être positive.")
    directory = audit_directory()
    try:
        names = sorted(
            (name for name in os.listdir(directory) if _AUDIT_FILENAME.fullmatch(name)),
            reverse=True,
        )
    except OSError as exc:
        raise AuditLogError(f"Impossible de lire les journaux d'audit : {exc}") from exc

    events: list[dict[str, object]] = []
    for name in names:
        try:
            with open(os.path.join(directory, name), "r", encoding="utf-8") as stream:
                lines = deque(stream, maxlen=limit)
        except OSError as exc:
            raise AuditLogError(f"Impossible de lire {name} : {exc}") from exc
        for line in reversed(lines):
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditLogError(f"Le journal {name} contient une ligne invalide.") from exc
            if not isinstance(event, dict):
                raise AuditLogError(f"Le journal {name} contient un événement invalide.")
            events.append(event)
            if len(events) >= limit:
                return events
    return events
