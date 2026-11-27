"""Explicable local file advice and optional metadata-only LLM review."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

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


@dataclass(frozen=True, slots=True)
class LLMReviewSettings:
    provider: str
    endpoint: str
    model: str
    api_key_env: str


class AIReviewError(RuntimeError):
    """Expected configuration, transport, or response error from an LLM review."""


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
    ".7z", ".csv", ".db", ".doc", ".docx", ".jpg", ".jpeg", ".kdbx",
    ".key", ".mp3", ".mp4", ".pdf", ".pem", ".png", ".ppt", ".pptx",
    ".ps1", ".py", ".sql", ".sqlite", ".txt", ".xls", ".xlsx", ".zip",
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
    extension = os.path.splitext(item.filename)[1].casefold()
    if extension in _SENSITIVE_EXTENSIONS or path_parts & _SENSITIVE_PATH_PARTS:
        return FileAdvice(
            "Important — Conserver",
            88,
            "Le type de fichier ou son emplacement ressemble à des données personnelles, de travail ou de projet.",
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


def llm_metadata(item: DetectedFile, *, now: float | None = None) -> dict[str, object]:
    """Build the deliberately minimal LLM payload; never include name, path or content."""
    current_time = time.time() if now is None else now

    def age_days(timestamp: float) -> int | None:
        if timestamp <= 0:
            return None
        return max(0, int((current_time - timestamp) / 86_400))

    return {
        "category": item.category_id,
        "extension": os.path.splitext(item.filename)[1].casefold(),
        "size_bytes": max(0, int(item.size)),
        "modified_age_days": age_days(item.modified),
        "accessed_age_days": age_days(item.accessed),
        "scanner_risk": item.risk,
    }


def _validate_endpoint(settings: LLMReviewSettings) -> str:
    if settings.provider not in {"ollama", "openai_compatible"}:
        raise AIReviewError("Choisissez Ollama local ou une API OpenAI-compatible dans les paramètres.")
    if not settings.model.strip():
        raise AIReviewError("Le nom du modèle IA n'est pas renseigné dans les paramètres.")

    endpoint = settings.endpoint.strip()
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise AIReviewError("L'adresse du service IA est invalide.")

    host = parsed.hostname.casefold()
    is_loopback = host in {"localhost", "127.0.0.1", "::1"}
    if settings.provider == "ollama":
        if not is_loopback:
            raise AIReviewError("Ollama doit être configuré sur la machine locale (localhost).")
        if parsed.scheme != "http":
            raise AIReviewError("Utilisez l'adresse HTTP locale par défaut d'Ollama.")
    elif parsed.scheme != "https" and not is_loopback:
        raise AIReviewError("Une API distante doit utiliser HTTPS.")

    base = endpoint.rstrip("/")
    if settings.provider == "ollama":
        return base if base.endswith("/api/chat") else f"{base}/api/chat"
    if base.endswith("/chat/completions"):
        return base
    if base.endswith("/v1"):
        return f"{base}/chat/completions"
    return f"{base}/v1/chat/completions"


def request_second_opinion(
    item: DetectedFile,
    settings: LLMReviewSettings,
    *,
    timeout: float = 45,
) -> str:
    """Ask the configured service for a second opinion using metadata only."""
    endpoint = _validate_endpoint(settings)
    metadata = json.dumps(llm_metadata(item), ensure_ascii=False)
    messages = [
        {
            "role": "system",
            "content": (
                "Tu aides à examiner des fichiers Windows à partir de métadonnées seulement. "
                "Tu ne vois ni le fichier, ni son nom, ni son chemin. Réponds en français en 2 ou 3 phrases, "
                "indique les incertitudes et ne présente jamais une suppression comme certaine."
            ),
        },
        {"role": "user", "content": metadata},
    ]

    if settings.provider == "ollama":
        body = {"model": settings.model.strip(), "messages": messages, "stream": False}
        headers = {"Content-Type": "application/json"}
    else:
        body = {
            "model": settings.model.strip(),
            "messages": messages,
            "max_tokens": 220,
            "temperature": 0.1,
        }
        headers = {"Content-Type": "application/json"}
        key_name = settings.api_key_env.strip()
        if not key_name or not key_name.replace("_", "a").isalnum() or key_name[0].isdigit():
            raise AIReviewError("Le nom de la variable d'environnement de la clé API est invalide.")
        api_key = os.environ.get(key_name)
        if not api_key:
            raise AIReviewError(
                f"La variable d'environnement {key_name} ne contient pas de clé API. "
                "PCMopping ne stocke pas la clé dans sa configuration."
            )
        headers["Authorization"] = f"Bearer {api_key}"

    request = urllib.request.Request(
        endpoint,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw_response = response.read(64 * 1024)
    except urllib.error.HTTPError as exc:
        raise AIReviewError(f"Le service IA a répondu avec le code HTTP {exc.code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise AIReviewError(f"Impossible de joindre le service IA : {exc}") from exc

    try:
        payload = json.loads(raw_response.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AIReviewError("Le service IA a renvoyé une réponse JSON invalide.") from exc

    try:
        if settings.provider == "ollama":
            content = payload["message"]["content"]
        else:
            content = payload["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as exc:
        raise AIReviewError("La réponse du service IA ne contient pas de texte exploitable.") from exc

    if not isinstance(content, str) or not content.strip():
        raise AIReviewError("Le service IA a renvoyé une réponse vide.")
    return content.strip()[:2_000]
