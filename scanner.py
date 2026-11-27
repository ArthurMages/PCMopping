"""
PCMopping - Moteur d'analyse complet du poste de travail
Détecte :
  - Fichiers fantômes (raccourcis .lnk cassés, téléchargements incomplets, verrous Office, fichiers 0 o, dossiers vides)
  - Fichiers temporaires, caches navigateurs (tous profils), journaux, crash dumps, miniatures, caches paquets/dev
  - Fichiers inutilisés (non modifiés/consultés depuis N jours) & anciens installateurs
  - Fichiers de sauvegarde résiduels (.bak, .old, .orig…)
  - Doublons exacts (groupement par taille + signature partielle + SHA-256 complet)
  - Gros fichiers oubliés (> seuil configurable)

Conçu avec garde-fous système stricts (jamais de suppression dans System32, Program Files, WinSxS,
jonctions NTFS, dépôts .git, ni téléchargement de placeholders cloud OneDrive).
"""

import ctypes
import fnmatch
import hashlib
import logging
import os
import stat as stat_mod
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from config import AppConfig
from lnk_parser import is_broken_shortcut

logger = logging.getLogger(__name__)

# Attributs Windows (st_file_attributes)
_FILE_ATTR_REPARSE_POINT = 0x0400
_FILE_ATTR_OFFLINE = 0x1000
_FILE_ATTR_RECALL_ON_OPEN = 0x00040000
_FILE_ATTR_RECALL_ON_DATA_ACCESS = 0x00400000
_CLOUD_ONLY_MASK = _FILE_ATTR_OFFLINE | _FILE_ATTR_RECALL_ON_OPEN | _FILE_ATTR_RECALL_ON_DATA_ACCESS


# ═══════════════════════════════════════════════════════════════
#  UTILITAIRES
# ═══════════════════════════════════════════════════════════════


def human_size(size_bytes: int) -> str:
    """Convertit un nombre d'octets en chaîne lisible (o, Ko, Mo, Go…)."""
    if size_bytes <= 0:
        return "0 o"
    val = float(size_bytes)
    for unit in ["o", "Ko", "Mo", "Go", "To"]:
        if abs(val) < 1024.0:
            if unit == "o":
                return f"{int(val)} {unit}"
            return f"{val:,.1f} {unit}".replace(",", " ")
        val /= 1024.0
    return f"{val:,.1f} Po".replace(",", " ")


def format_age_days(ts: float, now: Optional[float] = None) -> str:
    if not ts:
        return "—"
    ref = now or time.time()
    days = max(0, int((ref - ts) / 86400))
    if days == 0:
        return "Aujourd'hui"
    if days == 1:
        return "Hier"
    if days < 30:
        return f"{days} j"
    months = days // 30
    if months < 12:
        return f"{months} mois"
    years = days / 365.0
    return f"{years:.1f} ans"


def get_local_drives() -> List[str]:
    """Retourne les lecteurs fixes locaux disponibles sous Windows (ex: ['C:\\\\', 'D:\\\\'])."""
    drives: List[str] = []
    try:
        import psutil

        for part in psutil.disk_partitions(all=False):
            opts = (part.opts or "").lower()
            if "cdrom" in opts:
                continue
            if part.mountpoint and os.path.exists(part.mountpoint):
                drives.append(part.mountpoint)
    except Exception:
        pass
    if not drives:
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        if os.path.exists(sys_drive):
            drives.append(sys_drive)
    return drives


def get_recycle_bin_info() -> Tuple[int, int]:
    """Retourne (taille_octets, nb_elements) de la Corbeille Windows via Shell32."""
    if os.name != "nt":
        return 0, 0

    class SHQUERYRBINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.c_ulong),
            ("i64Size", ctypes.c_longlong),
            ("i64NumItems", ctypes.c_longlong),
        ]

    try:
        info = SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        res = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if res == 0:
            return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))
    except Exception:
        pass
    return 0, 0


def empty_recycle_bin() -> bool:
    """Vide la Corbeille Windows sans boîte de dialogue (retourne True si succès)."""
    if os.name != "nt":
        return False
    try:
        # SHERB_NOCONFIRMATION (1) | SHERB_NOPROGRESSUI (2) | SHERB_NOSOUND (4) = 7
        res = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
        return res in (0, -2147418113)  # S_OK or empty
    except Exception:
        return False


# ═══════════════════════════════════════════════════════════════
#  MÉTADONNÉES DES CATÉGORIES
# ═══════════════════════════════════════════════════════════════


@dataclass(frozen=True)
class CategoryMeta:
    id: str
    name: str
    icon: str
    description: str
    risk: str  # "low" | "medium" | "high"
    default_selected: bool


CATEGORIES: List[CategoryMeta] = [
    CategoryMeta("ghost_shortcuts", "Raccourcis fantômes", "👻", "Raccourcis .lnk dont la cible n'existe plus", "low", True),
    CategoryMeta("ghost_incomplete", "Téléchargements & verrous fantômes", "👻", "Fichiers .crdownload, .part, .partial et verrous ~$*", "low", True),
    CategoryMeta("empty_files", "Fichiers vides (0 octet)", "📄", "Fichiers vides inutiles (hors marqueurs de code)", "low", True),
    CategoryMeta("empty_dirs", "Dossiers vides", "📁", "Répertoires ne contenant aucun fichier", "low", False),
    CategoryMeta("system_temp", "Fichiers temporaires", "🗑️", "Fichiers .tmp, .temp, ~*.* et dossiers Temp", "low", True),
    CategoryMeta("browser_cache", "Caches navigateurs", "🌐", "Caches Chrome, Edge, Firefox, Brave, Opera, Vivaldi", "low", True),
    CategoryMeta("log_files", "Journaux & Logs", "📋", "Fichiers .log, .etl et journaux système", "low", True),
    CategoryMeta("crash_dumps", "Rapports d'erreurs & dumps", "💥", "Dumps mémoire .dmp, .mdmp, rapports WER", "low", True),
    CategoryMeta("thumbnails", "Miniatures & métadonnées", "🖼️", "thumbcache_*.db, Thumbs.db, .DS_Store", "low", True),
    CategoryMeta("package_cache", "Caches paquets & Dev", "🐍", "Caches pip, uv, npm, NuGet, __pycache__, .pytest_cache", "low", True),
    CategoryMeta("backup_files", "Fichiers de sauvegarde", "💾", "Fichiers .bak, .backup, .old, .orig, .save", "medium", False),
    CategoryMeta("installer_cache", "Installateurs & résidus", "📦", "Anciens installateurs dans Téléchargements et résidus .msi", "medium", False),
    CategoryMeta("unused_files", "Fichiers inutilisés", "🕸️", "Fichiers dormants non touchés depuis le seuil défini", "medium", False),
    CategoryMeta("duplicate_files", "Fichiers en double", "👯", "Doublons exacts détectés par empreinte SHA-256", "medium", False),
    CategoryMeta("prefetch", "Prefetch Windows", "⚡", "Fichiers de pré-chargement Windows (.pf)", "medium", False),
    CategoryMeta("windows_update", "Cache Windows Update", "🔄", "Fichiers téléchargés par Windows Update", "medium", False),
    CategoryMeta("recent_links", "Historique fichiers récents", "🔗", "Raccourcis Windows Recent valides", "medium", False),
    CategoryMeta("large_files", "Gros fichiers oubliés", "🐘", "Fichiers dépassant le seuil de taille (à vérifier)", "high", False),
]

CATEGORY_MAP: Dict[str, CategoryMeta] = {c.id: c for c in CATEGORIES}


# ═══════════════════════════════════════════════════════════════
#  MODÈLE D'ÉLÉMENT DÉTECTÉ
# ═══════════════════════════════════════════════════════════════


@dataclass
class DetectedFile:
    """Fichier ou dossier vide détecté lors d'une analyse."""

    path: str
    size: int
    category_id: str
    category_name: str
    category_icon: str
    modified: float
    accessed: float
    created: float
    risk: str  # "low" | "medium" | "high"
    reason: str
    is_dir: bool = False
    selected: bool = True
    extra: str = ""

    @property
    def size_human(self) -> str:
        if self.is_dir:
            return "Dossier"
        return human_size(self.size)

    @property
    def modified_date(self) -> str:
        try:
            return datetime.fromtimestamp(self.modified).strftime("%d/%m/%Y %H:%M")
        except (OSError, ValueError):
            return "—"

    @property
    def accessed_date(self) -> str:
        try:
            return datetime.fromtimestamp(self.accessed).strftime("%d/%m/%Y %H:%M")
        except (OSError, ValueError):
            return "—"

    @property
    def filename(self) -> str:
        return os.path.basename(self.path) or self.path


# ═══════════════════════════════════════════════════════════════
#  RÈGLES & PROTECTION SYSTÈME
# ═══════════════════════════════════════════════════════════════

_TEMP_EXTS = {".tmp", ".temp", ".~tmp"}
_INCOMPLETE_EXTS = {".crdownload", ".part", ".partial", ".opdownload", ".!ut", ".bc!"}
_LOG_EXTS = {".log", ".etl"}
_DUMP_EXTS = {".dmp", ".mdmp", ".hdmp", ".wer"}
_BACKUP_EXTS = {".bak", ".backup", ".old", ".orig", ".save", ".sav"}
_INSTALLER_EXTS = {".exe", ".msi", ".msix", ".msixbundle", ".appx", ".iso", ".cab"}
_EMPTY_SAFE_NAMES = {
    "__init__.py",
    ".gitkeep",
    ".keep",
    ".placeholder",
    ".nomedia",
    "py.typed",
    ".nojekyll",
}
_THUMBNAIL_EXACT = {"thumbs.db", ".ds_store", "desktop.ini"}  # desktop.ini NEVER deleted -> kept out of match below!
_META_JUNK_EXACT = {"thumbs.db", ".ds_store", "ehthumbs.db", "ehthumbs_vista.db"}

# Répertoires ignorés pour la traversée profonde afin de protéger le système
_SKIP_DIR_NAMES_LOWER = {
    ".git",
    ".svn",
    ".hg",
    "$recycle.bin",
    "system volume information",
    "winsxs",
}

# Dossiers runtime/env par nom exact de segment (ne pas marquer comme fichiers utilisateur dormants)
_ENV_DIR_NAMES = {
    "node_modules",
    "venv",
    ".venv",
    ".conda",
    "site-packages",
    ".vscode",
    ".rustup",
    ".cargo",
    ".gradle",
    ".m2",
}


def _build_runtime_prefixes() -> Tuple[str, ...]:
    userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
    localappdata = os.environ.get("LOCALAPPDATA", os.path.join(userprofile, "AppData", "Local"))
    appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))
    appdata_root = os.path.dirname(localappdata) if os.path.basename(localappdata).lower() == "local" else os.path.join(userprofile, "AppData")
    win = os.environ.get("WINDIR", "C:\\Windows")
    programdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
    sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
    pf = os.environ.get("ProgramFiles", os.path.join(sys_drive, "Program Files"))
    pf86 = os.environ.get("ProgramFiles(x86)", os.path.join(sys_drive, "Program Files (x86)"))
    raw = [appdata_root, localappdata, appdata, win, programdata, pf, pf86]
    return tuple(os.path.normcase(os.path.normpath(p)) for p in raw if p)

# Dossiers de cache dev dont les fichiers peuvent être nettoyés directement
_DEV_CACHE_DIR_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "pip-wheel-metadata",
}


def _build_protected_prefixes() -> Tuple[str, ...]:
    win = os.environ.get("WINDIR", "C:\\Windows")
    sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
    pf = os.environ.get("ProgramFiles", os.path.join(sys_drive, "Program Files"))
    pf86 = os.environ.get("ProgramFiles(x86)", os.path.join(sys_drive, "Program Files (x86)"))
    raw = [
        os.path.join(win, "System32"),
        os.path.join(win, "SysWOW64"),
        os.path.join(win, "WinSxS"),
        os.path.join(win, "Boot"),
        os.path.join(win, "servicing"),
        os.path.join(win, "SystemApps"),
        os.path.join(win, "Fonts"),
        os.path.join(win, "Assembly"),
        os.path.join(win, "Microsoft.NET"),
        os.path.join(win, "INF"),
        pf,
        pf86,
        os.path.join(sys_drive, "$Recycle.Bin"),
        os.path.join(sys_drive, "System Volume Information"),
        os.path.join(sys_drive, "Recovery"),
        os.path.join(sys_drive, "$WinREAgent"),
        os.path.join(os.environ.get("PROGRAMDATA", "C:\\ProgramData"), "Microsoft", "Windows Defender"),
    ]
    return tuple(os.path.normcase(os.path.normpath(p)) for p in raw if p)


def _discover_browser_cache_dirs(localappdata: str, appdata: str) -> List[Tuple[str, str]]:
    """Découvre dynamiquement tous les profils Chrome, Edge, Brave, Vivaldi, Opera, Firefox."""
    results: List[Tuple[str, str]] = []

    chromium_browsers = [
        ("Chrome", os.path.join(localappdata, "Google", "Chrome", "User Data")),
        ("Edge", os.path.join(localappdata, "Microsoft", "Edge", "User Data")),
        ("Brave", os.path.join(localappdata, "BraveSoftware", "Brave-Browser", "User Data")),
        ("Vivaldi", os.path.join(localappdata, "Vivaldi", "User Data")),
    ]
    cache_subdirs = [
        "Cache",
        os.path.join("Code Cache"),
        "GPUCache",
        os.path.join("Service Worker", "CacheStorage"),
        "DawnCache",
        "GrShaderCache",
    ]
    for browser_name, user_data in chromium_browsers:
        if not os.path.isdir(user_data):
            continue
        shader = os.path.join(user_data, "ShaderCache")
        if os.path.isdir(shader):
            results.append((f"{browser_name} (ShaderCache)", shader))
        try:
            for entry in os.scandir(user_data):
                if entry.is_dir(follow_symlinks=False) and (
                    entry.name == "Default" or entry.name.startswith("Profile ")
                ):
                    for sub in cache_subdirs:
                        p = os.path.join(entry.path, sub)
                        if os.path.isdir(p):
                            results.append((f"{browser_name} [{entry.name}]", p))
        except OSError:
            pass

    opera_cache = os.path.join(appdata, "Opera Software", "Opera Stable", "Cache")
    if os.path.isdir(opera_cache):
        results.append(("Opera", opera_cache))

    ff_profiles = os.path.join(localappdata, "Mozilla", "Firefox", "Profiles")
    if os.path.isdir(ff_profiles):
        try:
            for entry in os.scandir(ff_profiles):
                if entry.is_dir(follow_symlinks=False):
                    for sub in ("cache2", "startupCache", "thumbnails"):
                        p = os.path.join(entry.path, sub)
                        if os.path.isdir(p):
                            results.append((f"Firefox [{entry.name}]", p))
        except OSError:
            pass

    return results


# ═══════════════════════════════════════════════════════════════
#  MOTEUR D'ANALYSE PRINCIPAL
# ═══════════════════════════════════════════════════════════════


class Scanner:
    """Moteur d'analyse asynchrone multi-modes pour PCMopping."""

    def __init__(self):
        self.results: List[DetectedFile] = []
        self.is_scanning: bool = False
        self.scan_mode: str = "quick"
        self.phase_label: str = "Prêt"
        self.total_size: int = 0
        self.files_detected: int = 0
        self.files_traversed: int = 0
        self.dirs_traversed: int = 0
        self.permission_skipped: int = 0
        self.current_file: str = ""
        self.current_category_name: str = ""
        self.current_category_icon: str = ""
        self.progress: float = 0.0
        self.was_cancelled: bool = False
        self.duration_sec: float = 0.0

        self._cancel_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._seen_paths: Set[str] = set()
        self._protected_prefixes = _build_protected_prefixes()
        self._runtime_prefixes = _build_runtime_prefixes()

    # ── Contrôle ─────────────────────────────────────────────

    def start_scan(
        self,
        mode: str = "quick",
        custom_paths: Optional[List[str]] = None,
        config: Optional[AppConfig] = None,
    ) -> None:
        if self.is_scanning:
            return

        cfg = config or AppConfig.load()
        self.results = []
        self.scan_mode = mode
        self.phase_label = "Initialisation de l'analyse…"
        self.total_size = 0
        self.files_detected = 0
        self.files_traversed = 0
        self.dirs_traversed = 0
        self.permission_skipped = 0
        self.current_file = ""
        self.current_category_name = ""
        self.current_category_icon = "🔍"
        self.progress = 0.0
        self.was_cancelled = False
        self.duration_sec = 0.0
        self._cancel_event.clear()
        self._seen_paths = set()
        self.is_scanning = True

        self._thread = threading.Thread(
            target=self._worker,
            args=(mode, custom_paths or [], cfg),
            daemon=True,
        )
        self._thread.start()

    def cancel(self) -> None:
        self._cancel_event.set()

    # ── Garde-fous chemins ───────────────────────────────────

    def _is_excluded(self, norm_lower: str, excluded_prefixes: Tuple[str, ...]) -> bool:
        for p in excluded_prefixes:
            if norm_lower == p or norm_lower.startswith(p + "\\"):
                return True
        return False

    def _is_protected(self, norm_lower: str) -> bool:
        for p in self._protected_prefixes:
            if norm_lower == p or norm_lower.startswith(p + "\\"):
                return True
        return False

    def _is_runtime_prefix(self, norm_lower: str) -> bool:
        for p in self._runtime_prefixes:
            if norm_lower == p or norm_lower.startswith(p + "\\"):
                return True
        return False

    @staticmethod
    def _entry_flags(entry: os.DirEntry) -> Tuple[Optional[os.stat_result], bool, bool]:
        """Retourne (stat, is_reparse, is_cloud_only)."""
        try:
            st = entry.stat(follow_symlinks=False)
            attrs = getattr(st, "st_file_attributes", 0)
            is_reparse = bool(attrs & _FILE_ATTR_REPARSE_POINT) or entry.is_symlink()
            is_cloud = bool(attrs & _CLOUD_ONLY_MASK)
            return st, is_reparse, is_cloud
        except (PermissionError, OSError):
            return None, False, False

    def _add_detection(
        self,
        path: str,
        st: Optional[os.stat_result],
        cat_id: str,
        reason: str,
        is_dir: bool = False,
        extra: str = "",
        cfg: Optional[AppConfig] = None,
    ) -> bool:
        if cfg and not cfg.is_category_enabled(cat_id):
            return False

        norm = os.path.normcase(os.path.normpath(path))
        if norm in self._seen_paths:
            return False
        self._seen_paths.add(norm)

        meta = CATEGORY_MAP[cat_id]
        size = 0 if is_dir else (st.st_size if st else 0)
        mtime = st.st_mtime if st else time.time()
        atime = getattr(st, "st_atime", mtime) if st else mtime
        ctime = getattr(st, "st_ctime", mtime) if st else mtime

        item = DetectedFile(
            path=path,
            size=size,
            category_id=meta.id,
            category_name=meta.name,
            category_icon=meta.icon,
            modified=mtime,
            accessed=atime,
            created=ctime,
            risk=meta.risk,
            reason=reason,
            is_dir=is_dir,
            selected=meta.default_selected,
            extra=extra,
        )
        self.results.append(item)
        self.total_size += size
        self.files_detected += 1
        self.current_file = path
        return True

    # ── Orchestrateur ────────────────────────────────────────

    def _worker(self, mode: str, custom_paths: List[str], cfg: AppConfig) -> None:
        t0 = time.time()
        excluded_prefixes = tuple(
            os.path.normcase(os.path.normpath(p)) for p in cfg.excluded_paths if p
        )
        now = time.time()
        unused_cutoff = now - cfg.unused_days * 86400
        installer_cutoff = now - cfg.old_installer_days * 86400
        large_threshold = cfg.large_file_mb * 1024 * 1024

        userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
        localappdata = os.environ.get("LOCALAPPDATA", os.path.join(userprofile, "AppData", "Local"))
        appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))
        downloads_dir = os.path.normcase(os.path.normpath(os.path.join(userprofile, "Downloads")))

        # Candidats potentiels pour la détection de doublons (size -> [(path, st)])
        dup_candidates: Dict[int, List[Tuple[str, os.stat_result]]] = defaultdict(list)

        try:
            # 1) Zones système & caches ciblées (exécutées en quick, user_profile et full)
            if mode in ("quick", "user_profile", "full"):
                self.phase_label = "Analyse des caches, journaux et fichiers temporaires…"
                self._scan_targeted_zones(cfg, excluded_prefixes, now, mode)

            if self._cancel_event.is_set():
                self.was_cancelled = True
                return

            # 2) Parcours complet (profil utilisateur, disques du poste ou dossiers choisis)
            roots: List[str] = []
            if mode == "user_profile":
                roots = [userprofile]
            elif mode == "full":
                roots = get_local_drives()
            elif mode == "custom":
                roots = [p for p in custom_paths if p and os.path.exists(p)]

            if roots:
                self.phase_label = "Inspection approfondie des fichiers du poste…"
                total_roots = len(roots)
                for idx, root in enumerate(roots):
                    if self._cancel_event.is_set():
                        break
                    base_prog = 0.25 if mode != "custom" else 0.0
                    span = (0.55 if cfg.detect_duplicates else 0.72) if mode != "custom" else (0.75 if cfg.detect_duplicates else 0.98)
                    self.progress = base_prog + (idx / max(1, total_roots)) * span
                    self._walk_tree(
                        root=root,
                        cfg=cfg,
                        excluded_prefixes=excluded_prefixes,
                        now=now,
                        unused_cutoff=unused_cutoff,
                        installer_cutoff=installer_cutoff,
                        large_threshold=large_threshold,
                        downloads_dir=downloads_dir,
                        dup_candidates=dup_candidates if (cfg.detect_duplicates and cfg.is_category_enabled("duplicate_files")) else None,
                        depth=0,
                        max_depth=cfg.scan_max_depth,
                        allow_deep_user_rules=(mode != "quick"),
                        respect_runtime_prefixes=(mode != "custom"),
                    )

            if self._cancel_event.is_set():
                self.was_cancelled = True
                return

            # 3) Phase Doublons exacts (si activée et candidats présents)
            if dup_candidates and cfg.detect_duplicates and cfg.is_category_enabled("duplicate_files"):
                self.phase_label = "Recherche des fichiers en double (SHA-256)…"
                self.current_category_name = CATEGORY_MAP["duplicate_files"].name
                self.current_category_icon = CATEGORY_MAP["duplicate_files"].icon
                self.progress = 0.82
                self._find_duplicates(dup_candidates, cfg)

            if self._cancel_event.is_set():
                self.was_cancelled = True
                return

            self.progress = 1.0
            self.phase_label = "Analyse terminée"

        except Exception as exc:
            logger.error("Erreur critique du scanner : %s", exc, exc_info=True)
        finally:
            self.duration_sec = round(time.time() - t0, 2)
            self.is_scanning = False

    # ── Zones ciblées (Mode Rapide + prélude) ────────────────

    def _scan_targeted_zones(
        self,
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
        now: float,
        mode: str,
    ) -> None:
        temp = os.environ.get("TEMP", "")
        tmp = os.environ.get("TMP", "")
        userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
        localappdata = os.environ.get("LOCALAPPDATA", os.path.join(userprofile, "AppData", "Local"))
        appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))
        programdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
        windir = os.environ.get("WINDIR", "C:\\Windows")

        zones: List[Tuple[str, str, str, int, Optional[Tuple[str, ...]]]] = []

        # Temp
        for p in {temp, tmp, os.path.join(windir, "Temp"), os.path.join(localappdata, "Microsoft", "Windows", "INetCache")}:
            if p and os.path.isdir(p):
                zones.append(("system_temp", "Fichiers temporaires", p, 5, None))

        # Caches navigateurs (tous profils)
        for label, p in _discover_browser_cache_dirs(localappdata, appdata):
            zones.append(("browser_cache", f"Cache {label}", p, 6, None))

        # Logs
        for p in [
            os.path.join(windir, "Logs"),
            os.path.join(windir, "debug"),
            os.path.join(localappdata, "Microsoft", "Windows", "DeliveryOptimization", "Logs"),
            os.path.join(programdata, "USOShared", "Logs"),
        ]:
            if os.path.isdir(p):
                zones.append(("log_files", "Journaux Windows", p, 4, (".log", ".etl", ".old")))

        # Crash dumps
        for p in [
            os.path.join(localappdata, "CrashDumps"),
            os.path.join(windir, "Minidump"),
            os.path.join(localappdata, "Microsoft", "Windows", "WER"),
            os.path.join(programdata, "Microsoft", "Windows", "WER"),
        ]:
            if os.path.isdir(p):
                zones.append(("crash_dumps", "Rapports d'erreurs", p, 4, None))

        # Miniatures
        explorer_dir = os.path.join(localappdata, "Microsoft", "Windows", "Explorer")
        if os.path.isdir(explorer_dir):
            zones.append(("thumbnails", "Cache miniatures Windows", explorer_dir, 1, ("thumbcache_", "iconcache_")))

        # Caches paquets
        for label, p in [
            ("pip", os.path.join(localappdata, "pip", "cache")),
            ("pip", os.path.join(localappdata, "pip", "Cache")),
            ("uv", os.path.join(localappdata, "uv", "cache")),
            ("npm", os.path.join(appdata, "npm-cache")),
            ("npm", os.path.join(localappdata, "npm-cache")),
            ("yarn", os.path.join(localappdata, "Yarn", "Cache")),
            ("pnpm", os.path.join(localappdata, "pnpm-store")),
            ("NuGet", os.path.join(localappdata, "NuGet", "v3-cache")),
        ]:
            if os.path.isdir(p):
                zones.append(("package_cache", f"Cache {label}", p, 6, None))

        # Prefetch / Windows Update / PatchCache
        prefetch_dir = os.path.join(windir, "Prefetch")
        if os.path.isdir(prefetch_dir):
            zones.append(("prefetch", "Prefetch Windows", prefetch_dir, 1, (".pf",)))

        wu_dir = os.path.join(windir, "SoftwareDistribution", "Download")
        if os.path.isdir(wu_dir):
            zones.append(("windows_update", "Cache Windows Update", wu_dir, 5, None))

        patch_dir = os.path.join(windir, "Installer", "$PatchCache$")
        if os.path.isdir(patch_dir):
            zones.append(("installer_cache", "Cache patchs Windows Installer", patch_dir, 3, None))

        # Raccourcis fantômes sur Bureau, Menu Démarrer, Recent
        shortcut_dirs = [
            os.path.join(userprofile, "Desktop"),
            os.path.join(appdata, "Microsoft", "Windows", "Start Menu"),
            os.path.join(appdata, "Microsoft", "Windows", "Recent"),
        ]

        total_steps = len(zones) + len(shortcut_dirs) + (1 if mode == "quick" else 0)
        done = 0

        for cat_id, reason_prefix, root, max_d, filter_hint in zones:
            if self._cancel_event.is_set():
                return
            meta = CATEGORY_MAP[cat_id]
            self.current_category_name = meta.name
            self.current_category_icon = meta.icon
            done += 1
            max_p = 0.95 if mode == "quick" else 0.22
            self.progress = (done / max(1, total_steps)) * max_p

            if not cfg.is_category_enabled(cat_id):
                continue

            self._scan_zone_dir(root, cat_id, reason_prefix, cfg, excluded_prefixes, 0, max_d, filter_hint)

        # Raccourcis fantômes & récents
        for sdir in shortcut_dirs:
            if self._cancel_event.is_set():
                return
            done += 1
            if not os.path.isdir(sdir):
                continue
            self.current_category_name = CATEGORY_MAP["ghost_shortcuts"].name
            self.current_category_icon = CATEGORY_MAP["ghost_shortcuts"].icon
            self._scan_shortcuts_dir(sdir, cfg, excluded_prefixes, 0, 3)

        # En mode quick, vérifier aussi Downloads / Desktop / Documents pour les fantômes & temp rapides
        if mode == "quick":
            for qdir in (
                os.path.join(userprofile, "Downloads"),
                os.path.join(userprofile, "Desktop"),
                os.path.join(userprofile, "Documents"),
            ):
                if os.path.isdir(qdir) and not self._cancel_event.is_set():
                    self._walk_tree(
                        root=qdir,
                        cfg=cfg,
                        excluded_prefixes=excluded_prefixes,
                        now=now,
                        unused_cutoff=now - cfg.unused_days * 86400,
                        installer_cutoff=now - cfg.old_installer_days * 86400,
                        large_threshold=cfg.large_file_mb * 1024 * 1024,
                        downloads_dir=os.path.normcase(os.path.normpath(os.path.join(userprofile, "Downloads"))),
                        dup_candidates=None,
                        depth=0,
                        max_depth=4,
                        allow_deep_user_rules=True,
                        respect_runtime_prefixes=True,
                    )

    def _scan_zone_dir(
        self,
        path: str,
        cat_id: str,
        reason_prefix: str,
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
        depth: int,
        max_depth: int,
        filter_hint: Optional[Tuple[str, ...]],
    ) -> None:
        if depth > max_depth or self._cancel_event.is_set():
            return
        norm = os.path.normcase(os.path.normpath(path))
        if self._is_excluded(norm, excluded_prefixes):
            return
        try:
            with os.scandir(path) as it:
                for entry in it:
                    if self._cancel_event.is_set():
                        return
                    st, is_reparse, _ = self._entry_flags(entry)
                    if st is None:
                        self.permission_skipped += 1
                        continue
                    if is_reparse:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        self.dirs_traversed += 1
                        self._scan_zone_dir(entry.path, cat_id, reason_prefix, cfg, excluded_prefixes, depth + 1, max_depth, filter_hint)
                    elif entry.is_file(follow_symlinks=False):
                        self.files_traversed += 1
                        self.current_file = entry.path
                        lname = entry.name.lower()
                        if filter_hint is not None:
                            if cat_id == "thumbnails":
                                if not (lname.startswith("thumbcache_") or lname.startswith("iconcache_")) or not lname.endswith(".db"):
                                    continue
                            elif not any(lname.endswith(ext) or ext in lname for ext in filter_hint):
                                continue
                        # Cas particulier Temp -> séparer logs & installeurs si pertinent
                        actual_cat = cat_id
                        reason = reason_prefix
                        if cat_id == "system_temp":
                            ext = os.path.splitext(lname)[1]
                            if ext in _LOG_EXTS:
                                actual_cat = "log_files"
                                reason = "Fichier journal dans Temp"
                            elif ext in _DUMP_EXTS:
                                actual_cat = "crash_dumps"
                                reason = "Dump d'erreur dans Temp"
                        self._add_detection(entry.path, st, actual_cat, reason, cfg=cfg)
        except (PermissionError, OSError):
            self.permission_skipped += 1

    def _scan_shortcuts_dir(
        self,
        path: str,
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
        depth: int,
        max_depth: int,
    ) -> None:
        if depth > max_depth or self._cancel_event.is_set():
            return
        norm = os.path.normcase(os.path.normpath(path))
        if self._is_excluded(norm, excluded_prefixes):
            return
        is_recent_folder = "\\recent" in norm
        try:
            with os.scandir(path) as it:
                for entry in it:
                    if self._cancel_event.is_set():
                        return
                    st, is_reparse, _ = self._entry_flags(entry)
                    if st is None:
                        self.permission_skipped += 1
                        continue
                    if is_reparse:
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        self._scan_shortcuts_dir(entry.path, cfg, excluded_prefixes, depth + 1, max_depth)
                    elif entry.is_file(follow_symlinks=False) and entry.name.lower().endswith(".lnk"):
                        self.files_traversed += 1
                        broken, target = is_broken_shortcut(entry.path)
                        if broken:
                            self._add_detection(
                                entry.path,
                                st,
                                "ghost_shortcuts",
                                f"Cible introuvable : {target}",
                                extra=target or "",
                                cfg=cfg,
                            )
                        elif is_recent_folder and cfg.is_category_enabled("recent_links"):
                            self._add_detection(
                                entry.path,
                                st,
                                "recent_links",
                                "Raccourci d'historique Windows Recent",
                                extra=target or "",
                                cfg=cfg,
                            )
        except (PermissionError, OSError):
            self.permission_skipped += 1

    # ── Parcours complet en une seule passe ──────────────────

    def _walk_tree(
        self,
        root: str,
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
        now: float,
        unused_cutoff: float,
        installer_cutoff: float,
        large_threshold: int,
        downloads_dir: str,
        dup_candidates: Optional[Dict[int, List[Tuple[str, os.stat_result]]]],
        depth: int,
        max_depth: int,
        allow_deep_user_rules: bool,
        respect_runtime_prefixes: bool = True,
        in_env_dir: bool = False,
    ) -> bool:
        """
        Parcourt un répertoire en une seule passe.
        Retourne True si le répertoire est vide après inspection (pour détection de dossiers vides).
        """
        if self._cancel_event.is_set():
            return False

        norm = os.path.normcase(os.path.normpath(root))
        if self._is_excluded(norm, excluded_prefixes) or self._is_protected(norm):
            return False

        dir_name_lower = os.path.basename(norm)
        if depth > 0 and dir_name_lower in _SKIP_DIR_NAMES_LOWER:
            return False

        if depth > max_depth:
            return False

        # Déterminer si ce répertoire est dans une zone applicative / runtime
        current_in_env = in_env_dir or (depth > 0 and dir_name_lower in _ENV_DIR_NAMES)
        in_runtime_zone = current_in_env or (respect_runtime_prefixes and self._is_runtime_prefix(norm))
        in_dev_cache_dir = dir_name_lower in _DEV_CACHE_DIR_NAMES
        in_downloads = norm == downloads_dir or norm.startswith(downloads_dir + "\\")

        try:
            entries = list(os.scandir(root))
        except (PermissionError, OSError):
            self.permission_skipped += 1
            return False

        self.dirs_traversed += 1
        if not entries:
            return True

        child_count = len(entries)
        empty_child_count = 0

        for entry in entries:
            if self._cancel_event.is_set():
                return False

            st, is_reparse, is_cloud = self._entry_flags(entry)
            if st is None:
                self.permission_skipped += 1
                continue
            if is_reparse:
                # Ne pas suivre les jonctions / liens symboliques
                continue

            if entry.is_dir(follow_symlinks=False):
                sub_is_empty = self._walk_tree(
                    root=entry.path,
                    cfg=cfg,
                    excluded_prefixes=excluded_prefixes,
                    now=now,
                    unused_cutoff=unused_cutoff,
                    installer_cutoff=installer_cutoff,
                    large_threshold=large_threshold,
                    downloads_dir=downloads_dir,
                    dup_candidates=dup_candidates,
                    depth=depth + 1,
                    max_depth=max_depth,
                    allow_deep_user_rules=allow_deep_user_rules,
                    respect_runtime_prefixes=respect_runtime_prefixes,
                    in_env_dir=current_in_env,
                )
                if sub_is_empty:
                    empty_child_count += 1
                    sub_norm = os.path.normcase(os.path.normpath(entry.path))
                    if (
                        cfg.detect_empty_dirs
                        and not in_runtime_zone
                        and not self._is_protected(sub_norm)
                        and not self._is_excluded(sub_norm, excluded_prefixes)
                    ):
                        self._add_detection(
                            entry.path,
                            st,
                            "empty_dirs",
                            "Dossier complètement vide",
                            is_dir=True,
                            cfg=cfg,
                        )
                continue

            if not entry.is_file(follow_symlinks=False):
                continue

            self.files_traversed += 1
            self.current_file = entry.path
            fpath = entry.path
            lname = entry.name.lower()
            ext = os.path.splitext(lname)[1]
            size = st.st_size
            mtime = st.st_mtime
            atime = getattr(st, "st_atime", mtime)

            # 1) Caches dev (__pycache__, .pytest_cache, etc.)
            if in_dev_cache_dir:
                self._add_detection(fpath, st, "package_cache", f"Artefact cache dev ({dir_name_lower})", cfg=cfg)
                continue

            # 2) Fichiers fantômes : raccourcis .lnk cassés
            if ext == ".lnk":
                broken, target = is_broken_shortcut(fpath)
                if broken:
                    self._add_detection(
                        fpath,
                        st,
                        "ghost_shortcuts",
                        f"Raccourci fantôme -> cible absente : {target}",
                        extra=target or "",
                        cfg=cfg,
                    )
                continue

            # 3) Téléchargements incomplets & verrous Office fantômes
            if ext in _INCOMPLETE_EXTS or (lname.startswith("~$") and (now - mtime) > 86400):
                reason = (
                    "Fichier verrou Office abandonné (~$)"
                    if lname.startswith("~$")
                    else f"Téléchargement incomplet ({ext})"
                )
                self._add_detection(fpath, st, "ghost_incomplete", reason, cfg=cfg)
                continue

            # 4) Fichiers temporaires & métadonnées
            if ext in _TEMP_EXTS or lname.startswith("~") and ext in (".tmp", ".wbk"):
                self._add_detection(fpath, st, "system_temp", f"Fichier temporaire ({ext})", cfg=cfg)
                continue

            if lname in _META_JUNK_EXACT:
                self._add_detection(fpath, st, "thumbnails", f"Métadonnée système ({entry.name})", cfg=cfg)
                continue

            # 5) Dumps d'erreurs & logs (hors runtime protégé)
            if ext in _DUMP_EXTS and not in_runtime_zone:
                self._add_detection(fpath, st, "crash_dumps", f"Rapport/dump de crash ({ext})", cfg=cfg)
                continue

            if ext in _LOG_EXTS and not in_runtime_zone:
                self._add_detection(fpath, st, "log_files", f"Fichier journal ({ext})", cfg=cfg)
                continue

            # Les règles suivantes ne s'appliquent qu'hors des répertoires applicatifs/runtime
            if in_runtime_zone or not allow_deep_user_rules:
                continue

            # 6) Fichiers vides (0 octet)
            if size == 0 and lname not in _EMPTY_SAFE_NAMES and not lname.startswith("."):
                self._add_detection(fpath, st, "empty_files", "Fichier fantôme vide (0 octet)", cfg=cfg)
                continue

            # 7) Sauvegardes résiduelles
            if ext in _BACKUP_EXTS:
                self._add_detection(fpath, st, "backup_files", f"Sauvegarde résiduelle ({ext})", cfg=cfg)
                continue

            # 8) Anciens installateurs dans Téléchargements
            if in_downloads and ext in _INSTALLER_EXTS and mtime < installer_cutoff:
                self._add_detection(
                    fpath,
                    st,
                    "installer_cache",
                    f"Ancien installateur téléchargé ({format_age_days(mtime, now)})",
                    cfg=cfg,
                )
                continue

            # 9) Enregistrer pour détection de doublons exacts (fichiers locaux >= 1 Ko)
            if dup_candidates is not None and size >= 1024 and not is_cloud:
                dup_candidates[size].append((fpath, st))

            # 10) Gros fichiers oubliés (> seuil)
            if size >= large_threshold:
                self._add_detection(
                    fpath,
                    st,
                    "large_files",
                    f"Gros fichier ({human_size(size)}, modifié il y a {format_age_days(mtime, now)})",
                    cfg=cfg,
                )
                continue

            # 11) Fichiers inutilisés / dormants (ni modifiés ni consultés depuis unused_days)
            last_touch = max(mtime, atime)
            if last_touch < unused_cutoff:
                self._add_detection(
                    fpath,
                    st,
                    "unused_files",
                    f"Inutilisé depuis {format_age_days(last_touch, now)}",
                    cfg=cfg,
                )

        return empty_child_count == child_count and child_count > 0

    # ── Détection de doublons (Taille -> QuickHash -> Full SHA-256) ─

    @staticmethod
    def _quick_hash(path: str, size: int) -> Optional[str]:
        chunk = 16384
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                h.update(f.read(chunk))
                if size > chunk * 2:
                    f.seek(-chunk, os.SEEK_END)
                    h.update(f.read(chunk))
            return h.hexdigest()
        except OSError:
            return None

    def _full_hash(self, path: str) -> Optional[str]:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                while True:
                    if self._cancel_event.is_set():
                        return None
                    buf = f.read(262144)
                    if not buf:
                        break
                    h.update(buf)
            return h.hexdigest()
        except OSError:
            return None

    def _find_duplicates(
        self,
        dup_candidates: Dict[int, List[Tuple[str, os.stat_result]]],
        cfg: AppConfig,
    ) -> None:
        potential_groups = [items for items in dup_candidates.values() if len(items) >= 2]
        total = len(potential_groups)
        for idx, group in enumerate(potential_groups):
            if self._cancel_event.is_set():
                return
            if idx % 20 == 0:
                self.progress = 0.82 + (idx / max(1, total)) * 0.16

            # Étape 1 : Quick hash
            by_qhash: Dict[str, List[Tuple[str, os.stat_result]]] = defaultdict(list)
            for path, st in group:
                if self._cancel_event.is_set():
                    return
                qh = self._quick_hash(path, st.st_size)
                if qh:
                    by_qhash[qh].append((path, st))

            # Étape 2 : Full SHA-256 pour collisions de quick hash
            for qgroup in by_qhash.values():
                if len(qgroup) < 2:
                    continue
                by_full: Dict[str, List[Tuple[str, os.stat_result]]] = defaultdict(list)
                for path, st in qgroup:
                    self.current_file = path
                    fh = self._full_hash(path)
                    if fh:
                        by_full[fh].append((path, st))

                for fgroup in by_full.values():
                    if len(fgroup) < 2:
                        continue
                    # Garder le fichier le plus ancien (ou chemin le plus court) comme original
                    fgroup.sort(key=lambda pair: (pair[1].st_mtime, len(pair[0]), pair[0]))
                    original_path = fgroup[0][0]
                    for dup_path, dup_st in fgroup[1:]:
                        self._add_detection(
                            dup_path,
                            dup_st,
                            "duplicate_files",
                            f"Doublon exact de : {original_path}",
                            extra=original_path,
                            cfg=cfg,
                        )

    # ── Agrégation résultats ─────────────────────────────────

    def get_results_by_category(self) -> Dict[str, List[DetectedFile]]:
        grouped: Dict[str, List[DetectedFile]] = {}
        for f in self.results:
            grouped.setdefault(f.category_id, []).append(f)
        return grouped

    def get_category_stats(self) -> List[Dict]:
        grouped = self.get_results_by_category()
        stats = []
        for cat_id, files in grouped.items():
            total_sz = sum(f.size for f in files)
            stats.append(
                {
                    "id": cat_id,
                    "name": files[0].category_name,
                    "icon": files[0].category_icon,
                    "count": len(files),
                    "size": total_sz,
                    "size_human": human_size(total_sz),
                    "risk": files[0].risk,
                }
            )
        stats.sort(key=lambda x: (x["size"], x["count"]), reverse=True)
        return stats
