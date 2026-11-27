"""Explicable, offline advice for detected files."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Literal

from pcmopping.core.scanner import DetectedFile

AdviceVerdict = Literal[
    "À supprimer (sûr)",
    "Probablement inutile",
    "À vérifier",
    "Important — Conserver",
]


@dataclass(frozen=True, slots=True)
class FileAdvice:
    verdict: AdviceVerdict
    confidence: int
    explanation: str


_CACHE_CATEGORIES = {
    "app_caches",
    "browser_cache",
    "delivery_optimization",
    "package_cache",
    "system_temp",
    "thumbnails",
    "uwp_cache",
}
_SENSITIVE_EXTENSIONS = {
    ".7z", ".csv", ".db", ".doc", ".docx", ".env", ".gpg", ".heic", ".jpg", ".jpeg",
    ".kdb", ".kdbx", ".key", ".mp3", ".mp4", ".ods", ".odt", ".p12", ".pdf", ".pem",
    ".pfx", ".png", ".ppk", ".ppt", ".pptx", ".ps1", ".psd", ".py", ".raw", ".sql",
    ".sqlite", ".sqlite3", ".txt", ".xls", ".xlsx", ".zip",
}
_SENSITIVE_PATH_PARTS = {
    "bureau",
    "desktop",
    "documents",
    "downloads",
    "onedrive",
    "pictures",
    "photos",
    "projects",
    "projets",
    "repositories",
    "source",
    "videos",
}


def advise_file(item: DetectedFile, *, now: float | None = None) -> FileAdvice:
    """Return a cautious, deterministic recommendation from scan metadata only.

    Confidence is a heuristic strength score, not a calibrated probability.
    The recommendation never changes selection state or deletes the item.
    """
    if item.risk == "high":
        return FileAdvice(
            "À vérifier",
            98,
            "Le scanner a marqué cette catégorie comme risquée ; conservez-la tant que son rôle n'est pas confirmé.",
        )

    if item.category_id == "ghost_shortcuts":
        return FileAdvice(
            "À supprimer (sûr)",
            96,
            "Le raccourci pointe vers une cible locale absente ; seul le fichier .lnk est concerné.",
        )

    path_parts = {part.casefold() for part in item.path.replace("/", "\\").split("\\") if part}
    low_name = item.filename.casefold()
    extension = os.path.splitext(low_name)[1]
    if (
        extension in _SENSITIVE_EXTENSIONS
        or low_name in _SENSITIVE_EXTENSIONS
        or low_name == ".env"
        or low_name.startswith(".env.")
    ):
        return FileAdvice(
            "Important — Conserver",
            88,
            "L'extension du fichier correspond à des données personnelles, de travail, clés ou archives.",
        )

    if item.category_id == "installer_cache" and extension in {".exe", ".msi", ".msix", ".appx", ".cab"}:
        current_time = time.time() if now is None else now
        age_days = max(0, int((current_time - item.modified) / 86_400))
        if age_days >= 30:
            return FileAdvice(
                "Probablement inutile",
                80,
                "Ancien programme d'installation ; généralement inutile si le logiciel est déjà installé.",
            )
        return FileAdvice(
            "À vérifier",
            72,
            "Fichier d'installation conservé dans Téléchargements ; vérifiez si vous souhaitez le garder.",
        )

    if path_parts & _SENSITIVE_PATH_PARTS:
        return FileAdvice(
            "Important — Conserver",
            88,
            "L'emplacement du fichier ressemble à un dossier personnel, de travail ou de projet.",
        )

    if item.category_id in _CACHE_CATEGORIES:
        current_time = time.time() if now is None else now
        age_days = max(0, int((current_time - item.modified) / 86_400))
        confidence = 88 if age_days >= 7 else 76
        age_note = "Le fichier est ancien et classé comme cache/temporaire." if age_days >= 7 else "Le fichier est classé comme cache/temporaire, mais peut être utilisé actuellement."
        return FileAdvice("Probablement inutile", confidence, age_note)

    if item.category_id in {"empty_dirs", "empty_files", "orphan_prefetch"}:
        return FileAdvice(
            "Probablement inutile",
            82,
            "Le scanner a détecté un élément vide ou un fichier Prefetch orphelin ; vérifiez son emplacement avant suppression.",
        )

    if item.category_id == "ghost_incomplete":
        current_time = time.time() if now is None else now
        age_days = max(0, int((current_time - item.modified) / 86_400))
        if age_days >= 1:
            return FileAdvice(
                "Probablement inutile",
                86,
                "Le téléchargement ou verrou incomplet est ancien ; vérifiez qu'aucune application ne l'utilise.",
            )
        return FileAdvice(
            "À vérifier",
            72,
            "Un téléchargement récent peut encore être actif ; ne le supprimez pas sans vérification.",
        )

    if item.category_id == "duplicate_files":
        return FileAdvice(
            "À vérifier",
            84,
            "Le contenu est identique à un autre fichier, mais son emplacement peut avoir une importance.",
        )

    if item.category_id == "unused_files":
        return FileAdvice(
            "À vérifier",
            78,
            "L'âge ou la date d'accès ne prouve pas qu'un fichier n'est plus utile.",
        )

    if item.risk == "medium":
        return FileAdvice(
            "À vérifier",
            76,
            "La catégorie nécessite une décision humaine selon votre usage.",
        )

    return FileAdvice(
        "À vérifier",
        60,
        "Les seules métadonnées disponibles ne suffisent pas à déterminer si ce fichier est utile.",
    )
