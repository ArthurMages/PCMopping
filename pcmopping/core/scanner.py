"""
PCMopping - Moteur d'analyse complet du poste de travail
Détecte :
  - Fichiers fantômes (raccourcis .lnk cassés, téléchargements incomplets, verrous Office,
    fichiers 0 o, dossiers vides, Prefetch orphelins, résidus d'apps désinstallées)
  - Fichiers temporaires, caches navigateurs (Web/GPU/Code/Sessions/Cookies/Historique),
    caches d'applications (Discord, VS Code, Steam, UWP/Xbox/Store…), journaux, crash dumps,
    miniatures, caches paquets/dev, Windows Update, Delivery Optimization, Windows.old
  - Fichiers inutilisés (non modifiés/consultés depuis N jours) & anciens installateurs
  - Fichiers de sauvegarde résiduels (.bak, .old, .orig…)
  - Doublons exacts (taille + empreinte rapide + SHA-256 complet, hors liens physiques/cloud)
  - Gros fichiers oubliés (> seuil configurable)
"""

import ctypes
import hashlib
import logging
import os
import re
import stat
import sys
import threading
import time
import winreg
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from pcmopping.core.config import AppConfig
from pcmopping.core.lnk_parser import is_broken_shortcut

logger = logging.getLogger(__name__)

# Attributs Windows (st_file_attributes)
_FILE_ATTR_SYSTEM = 0x0004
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
    return f"{days / 365.0:.1f} ans"


_DRIVES_CACHE: Tuple[float, List[str]] = (0.0, [])
_DRIVES_CACHE_TTL = 20.0
_DRIVES_LOCK = threading.Lock()


def get_local_drives(max_age: float = _DRIVES_CACHE_TTL) -> List[str]:
    """Retourne les lecteurs locaux (fixes/amovibles) disponibles sous Windows.

    Les lecteurs réseau et CD-ROM sont exclus : un partage réseau déconnecté peut bloquer
    l'interface plusieurs secondes et une analyse complète ne doit jamais nettoyer un NAS.
    Le résultat est mis en cache quelques secondes car il est demandé à chaque navigation.
    """
    global _DRIVES_CACHE
    now = time.monotonic()
    with _DRIVES_LOCK:
        stamp, cached = _DRIVES_CACHE
        if cached and now - stamp < max_age:
            return list(cached)

    drives: List[str] = []
    try:
        import psutil

        for part in psutil.disk_partitions(all=False):
            opts = (part.opts or "").lower()
            if "cdrom" in opts or "remote" in opts:
                continue
            if part.mountpoint and os.path.exists(part.mountpoint):
                drives.append(part.mountpoint)
    except Exception:
        pass
    if not drives:
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        if os.path.exists(sys_drive):
            drives.append(sys_drive)
    with _DRIVES_LOCK:
        _DRIVES_CACHE = (time.monotonic(), list(drives))
    return drives


def _file_age_reference(st: os.stat_result) -> float:
    """Horodatage le plus récent entre modification et création (création = st_birthtime/ctime sous Windows).

    Un installateur qui extrait une archive dans %TEMP% conserve les dates de modification
    d'origine (parfois anciennes) : seule la date de création révèle que le fichier est neuf.
    """
    mtime = st.st_mtime
    birth = getattr(st, "st_birthtime", None)
    if birth is None and os.name == "nt":
        birth = st.st_ctime
    return max(mtime, birth or 0.0)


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
    """Vide la Corbeille Windows sans boîte de dialogue."""
    if os.name != "nt":
        return False
    try:
        res = ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7)
        return res in (0, -2147418113)
    except Exception:
        return False


def _resolve_user_shell_folders(userprofile: str, appdata: str) -> Dict[str, str]:
    """Résout les dossiers utilisateur Windows (gère OneDrive KFM et Windows localisé)."""
    resolved = {
        "Desktop": os.path.join(userprofile, "Desktop"),
        "Documents": os.path.join(userprofile, "Documents"),
        "Downloads": os.path.join(userprofile, "Downloads"),
        "Start Menu": os.path.join(appdata, "Microsoft", "Windows", "Start Menu"),
        "Recent": os.path.join(appdata, "Microsoft", "Windows", "Recent"),
    }
    if os.name != "nt":
        return resolved

    reg_mapping = {
        "Desktop": "Desktop",
        "Personal": "Documents",
        "{374DE290-123F-4565-9164-39C4925E467B}": "Downloads",
        "Start Menu": "Start Menu",
        "Recent": "Recent",
    }
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        ) as key:
            for val_name, target_key in reg_mapping.items():
                try:
                    raw, _ = winreg.QueryValueEx(key, val_name)
                    if isinstance(raw, str) and raw.strip():
                        exp = os.path.expandvars(raw.strip())
                        if "%" not in exp and os.path.isdir(exp):
                            resolved[target_key] = os.path.normpath(exp)
                except OSError:
                    pass
    except OSError:
        pass
    return resolved


# ═══════════════════════════════════════════════════════════════
#  MÉTADONNÉES DES CATÉGORIES (27 CATÉGORIES)
# ═══════════════════════════════════════════════════════════════


@dataclass(frozen=True, slots=True)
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
    CategoryMeta("orphan_prefetch", "Prefetch orphelins", "👻", "Fichiers .pf dont l'application n'est plus installée", "low", True),
    CategoryMeta("system_temp", "Fichiers temporaires", "🗑️", "Fichiers .tmp, .temp, ~*.* et dossiers Temp", "low", True),
    CategoryMeta("browser_cache", "Caches navigateurs", "🌐", "Caches Web, GPU, Code Cache (Edge, Chrome, Brave, Opera, Vivaldi, Firefox)", "low", True),
    CategoryMeta("browser_history", "Historique & traces navigateurs", "🕵️", "Historiques, Visited Links, Top Sites et formulaires", "medium", False),
    CategoryMeta("browser_cookies", "Cookies navigateurs", "🍪", "Cookies de sites web Chrome, Edge, Brave, Opera, Vivaldi, Firefox", "medium", False),
    CategoryMeta("browser_sessions", "Sessions & onglets navigateurs", "🪟", "Sessions ouvertes, onglets récents et sauvegardes de session", "medium", False),
    CategoryMeta("app_caches", "Caches d'applications", "🎮", "Caches Discord, VS Code, Slack, Teams, Spotify, Steam, Epic, GPU", "low", True),
    CategoryMeta("uwp_cache", "Caches Store, Xbox & UWP", "🛍️", "Fichiers temporaires TempState et INetCache des apps Microsoft Store / Xbox", "low", True),
    CategoryMeta("log_files", "Journaux & Logs", "📋", "Fichiers .log, .etl et journaux système", "low", True),
    CategoryMeta("crash_dumps", "Rapports d'erreurs & dumps", "💥", "Dumps mémoire .dmp, .mdmp, rapports WER", "low", True),
    CategoryMeta("thumbnails", "Miniatures & métadonnées", "🖼️", "thumbcache_*.db, Thumbs.db, .DS_Store", "low", True),
    CategoryMeta("package_cache", "Caches paquets & Dev", "🐍", "Caches pip, uv, npm, NuGet, Composer, __pycache__, .pytest_cache", "low", True),
    CategoryMeta("backup_files", "Fichiers de sauvegarde", "💾", "Fichiers .bak, .backup, .old, .orig, .save", "medium", False),
    CategoryMeta("installer_cache", "Installateurs & résidus", "📦", "Anciens installateurs Téléchargements & téléchargements obsolètes", "medium", False),
    CategoryMeta("unused_files", "Fichiers inutilisés", "🕸️", "Fichiers dormants non touchés depuis le seuil défini", "medium", False),
    CategoryMeta("duplicate_files", "Fichiers en double", "👯", "Doublons exacts détectés par empreinte SHA-256", "medium", False),
    CategoryMeta("prefetch", "Prefetch Windows (actifs)", "⚡", "Fichiers de pré-chargement Windows (.pf) actifs", "medium", False),
    CategoryMeta("windows_update", "Cache Windows Update", "🔄", "Fichiers téléchargés par Windows Update", "medium", False),
    CategoryMeta("delivery_optimization", "Optimisation de livraison Windows", "📡", "Cache P2P Windows Delivery Optimization", "low", True),
    CategoryMeta("recent_links", "Historique fichiers récents", "🔗", "Raccourcis Windows Recent valides", "medium", False),
    CategoryMeta("large_files", "Gros fichiers oubliés", "🐘", "Fichiers dépassant le seuil de taille (à vérifier)", "high", False),
    CategoryMeta("windows_old", "Ancienne installation Windows.old", "🏛️", "Dossier C:\\Windows.old d'une ancienne mise à niveau", "high", False),
    CategoryMeta("app_remnants", "Résidus d'apps désinstallées", "🏚️", "Dossiers AppData potentiellement orphelins (à vérifier)", "high", False),
]

CATEGORY_MAP: Dict[str, CategoryMeta] = {c.id: c for c in CATEGORIES}


# ═══════════════════════════════════════════════════════════════
#  MODÈLE D'ÉLÉMENT DÉTECTÉ
# ═══════════════════════════════════════════════════════════════


@dataclass(slots=True)
class DetectedFile:
    """Fichier ou dossier détecté lors d'une analyse."""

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
        if self.is_dir and self.size == 0:
            return "Dossier"
        if self.is_dir:
            return f"Dossier ({human_size(self.size)})"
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
_INCOMPLETE_EXTS = {".crdownload", ".part", ".partial", ".opdownload", ".!ut", ".bc!", ".aria2", ".tmpdownload"}
_LOG_EXTS = {".log", ".etl"}
_DUMP_EXTS = {".dmp", ".mdmp", ".hdmp", ".wer"}
# NB : ".sav" / ".save" ne sont PAS des sauvegardes résiduelles : ce sont des sauvegardes
# de jeux vidéo (Skyrim, Stardew, émulateurs…) ou des données SPSS. Ne jamais les proposer.
_BACKUP_EXTS = {".bak", ".backup", ".old", ".orig"}
_INSTALLER_EXTS = {".exe", ".msi", ".msix", ".msixbundle", ".appx", ".iso", ".cab"}
_BINARY_EXTS = (".exe", ".dll", ".sys")

# Âges minimaux avant de proposer un élément : évite de supprimer un fichier en cours
# d'écriture (installateur qui extrait dans %TEMP%, téléchargement en pause, journal actif…).
_MIN_TEMP_AGE_SEC = 24 * 3600
_MIN_RUNTIME_TEMP_AGE_SEC = 7 * 24 * 3600
_MIN_INCOMPLETE_AGE_SEC = 7 * 24 * 3600
_MIN_ACTIVE_AGE_SEC = 24 * 3600
_MAX_OFFICE_LOCK_SIZE = 4096

_EMPTY_SAFE_NAMES = {
    "__init__.py",
    "__main__.py",
    "conftest.py",
    ".gitkeep",
    ".keep",
    ".placeholder",
    ".nomedia",
    "py.typed",
    ".nojekyll",
    "nul",
    "lock",
    "_success",
    "done",
    "portable",
    "portable.txt",
    "portable.dat",
    "portable.ini",
    "cachedir.tag",
}
# Fichiers vides servant de marqueurs/verrous à des applications : leur présence compte.
_EMPTY_SAFE_EXTS = {
    ".lock", ".lck", ".pid", ".marker", ".flag", ".stamp", ".keep", ".ok", ".done",
    ".sentinel", ".ready", ".pyi", ".installed", ".portable",
}
_META_JUNK_EXACT = {"thumbs.db", ".ds_store", "ehthumbs.db", "ehthumbs_vista.db"}
_PROTECTED_SENSITIVE_EXTS = {
    ".kdbx", ".kdb", ".ppk", ".pem", ".pfx", ".p12", ".gpg", ".asc", ".key", ".jks",
    ".keystore", ".ovpn", ".psafe3", ".opvault", ".1pux", ".1pif", ".wallet", ".p7b",
    ".cer", ".crt", ".der", ".age",
}
_PROTECTED_SENSITIVE_NAMES = {
    "wallet.dat", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "known_hosts",
    "authorized_keys", "credentials", ".env", ".netrc", "_netrc", ".pgpass",
    "key3.db", "key4.db", "logins.json", "cert9.db", "login data",
}
# Marqueurs d'un projet de développement : à l'intérieur, un fichier vide, un dossier vide
# ou un fichier « ancien » fait partie du projet et ne doit pas être proposé.
_PROJECT_MARKER_NAMES = {
    ".git", ".hg", ".svn", "pyproject.toml", "setup.py", "setup.cfg", "package.json",
    "cargo.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "cmakelists.txt",
    "makefile", "composer.json", "gemfile", "pubspec.yaml", "mix.exs", "deno.json",
}
_PROJECT_MARKER_EXTS = (".sln", ".csproj", ".vcxproj", ".xcodeproj", ".uproject", ".godot")
_SAVE_HINT_NAMES = {
    "save", "saves", "savegames", "savegame", "saved games", "savedata", "saved", "userdata",
    "profiles", "worlds", "screenshots",
}
_SAVE_HINT_EXTS = (".sav", ".save", ".ess", ".fos", ".lsv", ".sl2", ".srm", ".state")
# Catégories qui, détectées dans un dossier personnel, ne sont pas cochées par défaut quand
# le conseiller local estime le fichier important (Documents, Bureau, extension de document…).
_USER_TREE_REVIEW_CATEGORIES = {"empty_files", "empty_dirs", "system_temp", "log_files", "crash_dumps", "backup_files"}
_CRITICAL_SYSTEM_FILENAMES = {
    "desktop.ini",
    "ntuser.dat",
    "ntuser.ini",
    "ntuser.dat.log",
    "ntuser.dat.log1",
    "ntuser.dat.log2",
    "usrclass.dat",
    "usrclass.dat.log",
    "usrclass.dat.log1",
    "usrclass.dat.log2",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "bootmgr",
    "bootnxt",
    "dumpstack.log",
    "dumpstack.log.tmp",
    "iconcache.db",
}

_SKIP_DIR_NAMES_LOWER = {
    ".git",
    ".svn",
    ".hg",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".azure",
    ".password-store",
    ".docker",
    ".pcmoppingquarantine",
    "node_modules",
    ".conda",
    ".rustup",
    "$recycle.bin",
    "system volume information",
    "winsxs",
    "$windows.~bt",
    "$windows.~ws",
    "$sysreset",
    "$getcurrent",
    "$winreagent",
    "msocache",
    "config.msi",
}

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
    # Profils d'autres utilisateurs, installations sur d'autres disques, bibliothèques de jeux
    "appdata",
    "programdata",
    "program files",
    "program files (x86)",
    "windowsapps",
    "steamapps",
    "steamlibrary",
    "epic games",
    "xboxgames",
}

_DEV_CACHE_DIR_NAMES = {
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".nox",
    "pip-wheel-metadata",
    ".parcel-cache",
    ".hypothesis",
}

_PROTECTED_USER_SHELL_NAMES = {
    "desktop",
    "bureau",
    "documents",
    "downloads",
    "téléchargements",
    "pictures",
    "images",
    "music",
    "musique",
    "videos",
    "vidéos",
    "favorites",
    "favoris",
    "links",
    "liens",
    "saved games",
    "contacts",
    "searches",
    "onedrive",
    "3d objects",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".azure",
}

# Binaires système Windows standards pouvant générer un .pf valide
_SYSTEM_PREFETCH_STEMS = {
    "applicationframehost", "attrib", "audiodg", "backgroundtaskhost", "calc",
    "chkdsk", "cleanmgr", "cmd", "compattelrunner", "conhost", "consent",
    "control", "credentialuibroker", "cscript", "csrss", "ctfmon", "defrag",
    "dism", "dllhost", "dwm", "dxdiag", "eventvwr", "explorer", "filecoauth",
    "fontdrvhost", "gamebar", "gamingservices", "hh", "ipconfig", "lockapp",
    "lsass", "mmc", "mscorsvw", "msedgewebview2", "mshta", "msiexec",
    "msinfo32", "mspaint", "mstsc", "net", "netsh", "ngen", "notepad",
    "onedrive", "onedrivesetup", "perfmon", "phoneexperiencehost", "pickerhost",
    "ping", "powershell", "pwsh", "reg", "regsvr32", "resmon", "robocopy",
    "rundll32", "runtimebroker", "sc", "schtasks", "searchapp", "searchfilterhost",
    "searchhost", "searchindexer", "searchprotocolhost", "services", "sfc",
    "shellexperiencehost", "sihost", "smartscreen", "smss", "snippingtool",
    "spoolsv", "sppsvc", "startmenuexperiencehost", "svchost", "systemsettings",
    "taskhostw", "taskkill", "tasklist", "textinputhost", "tiworker",
    "trustedinstaller", "useroobebroker", "usoclient", "vssvc", "werfault",
    "widgets", "widgetservice", "windowsterminal", "wininit", "winlogon",
    "winstore.app", "wmiprvse", "wscript", "wt", "wuauclt", "xcopy",
}

_KNOWN_SYSTEM_APPDATA_NAMES = {
    "microsoft",
    "windows",
    "packages",
    "temp",
    "programs",
    "virtualstore",
    "crashdumps",
    "d3dscache",
    "elevateddiagnostics",
    "connecteddevicesplatform",
    "comms",
    "fontconfig",
    "diagnostics",
    "peerdistrep",
    "publishers",
    "low",
    "history",
    "historique",
    "inethistory",
    "temporary internet files",
    "application data",
    "user data",
    "placeholdertilelogofolder",
    "package cache",
    "squirreltemp",
    "webcache",
    "cache",
    "caches",
    "crashpad",
    "pip",
    "uv",
    "npm",
    "npm-cache",
    "yarn",
    "pnpm",
    "pnpm-store",
    "nuget",
    "composer",
    "jedi",
    "go-build",
    "ruff",
    "kotlin",
    "pipenv",
    "python",
    "google",
    "mozilla",
    "bravesoftware",
    "vivaldi",
    "opera software",
    "cef",
    "jxbrowser",
    "intel",
    "amd",
    "nvidia",
    "realtek",
    "iconcache",
    "assembly",
    "pcmopping",
    "antigravity",
    "aws",
    "azure",
    "gcloud",
    "docker",
    "docker-secrets-engine",
    "codota",
    "tabnine",
    "copilot",
    "cloud-code",
    "playwright",
    "ms-playwright",
    "huggingface",
    "torch",
    "matplotlib",
    "jupyter",
    "ipython",
    "node-gyp",
    "backup",
    "backups",
}


def _build_protected_prefixes() -> Tuple[str, ...]:
    win = os.environ.get("WINDIR", "C:\\Windows")
    sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
    pf = os.environ.get("ProgramFiles", os.path.join(sys_drive, "Program Files"))
    pf86 = os.environ.get("ProgramFiles(x86)", os.path.join(sys_drive, "Program Files (x86)"))
    pdata = os.environ.get("PROGRAMDATA", os.path.join(sys_drive, "ProgramData"))
    userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
    localappdata = os.environ.get("LOCALAPPDATA", os.path.join(userprofile, "AppData", "Local"))
    appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))

    raw = [
        win,
        pf,
        pf86,
        os.path.join(sys_drive, "$Recycle.Bin"),
        os.path.join(sys_drive, "System Volume Information"),
        os.path.join(sys_drive, "Recovery"),
        os.path.join(sys_drive, "$WinREAgent"),
        os.path.join(pdata, "Microsoft", "Windows Defender"),
        os.path.join(pdata, "Microsoft", "Crypto"),
        os.path.join(pdata, "Microsoft", "Protect"),
        os.path.join(pdata, "Package Cache"),
        os.path.join(appdata, "Microsoft", "Protect"),
        os.path.join(appdata, "Microsoft", "Crypto"),
        os.path.join(appdata, "Microsoft", "Credentials"),
        os.path.join(appdata, "Microsoft", "Vault"),
        os.path.join(localappdata, "Microsoft", "Credentials"),
        os.path.join(localappdata, "Microsoft", "Vault"),
        os.path.join(userprofile, ".ssh"),
        os.path.join(userprofile, ".gnupg"),
        os.path.join(userprofile, ".aws"),
        os.path.join(userprofile, ".kube"),
        os.path.join(userprofile, ".azure"),
    ]
    return tuple(os.path.normcase(os.path.normpath(p)) for p in raw if p) + _build_self_prefixes()


def _build_self_prefixes() -> Tuple[str, ...]:
    """Emplacements de PCMopping lui-même : jamais proposés, même depuis les zones Temp."""
    userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
    localappdata = os.environ.get("LOCALAPPDATA", os.path.join(userprofile, "AppData", "Local"))
    appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))
    raw = [
        # Audit, quarantaine, configuration, sauvegardes .reg
        os.path.join(localappdata, "PCMopping"),
        os.path.join(appdata, "PCMopping"),
    ]
    # Exécutable PyInstaller en cours : son dossier d'extraction (_MEI*) vit dans %TEMP%
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        raw.append(meipass)
    return tuple(os.path.normcase(os.path.normpath(p)) for p in raw if p)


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


@dataclass(slots=True)
class _BrowserTargets:
    cache_dirs: List[Tuple[str, str]]
    history_files: List[Tuple[str, str]]
    cookie_files: List[Tuple[str, str]]
    session_targets: List[Tuple[str, str, bool]]  # (label, path, is_dir)


def _discover_browser_targets(localappdata: str, appdata: str) -> _BrowserTargets:
    """Découvre caches, historiques, cookies et sessions de tous les navigateurs installés."""
    caches: List[Tuple[str, str]] = []
    histories: List[Tuple[str, str]] = []
    cookies: List[Tuple[str, str]] = []
    sessions: List[Tuple[str, str, bool]] = []

    chromium_browsers = [
        ("Chrome", os.path.join(localappdata, "Google", "Chrome", "User Data")),
        ("Chrome Beta", os.path.join(localappdata, "Google", "Chrome Beta", "User Data")),
        ("Chrome SxS", os.path.join(localappdata, "Google", "Chrome SxS", "User Data")),
        ("Edge", os.path.join(localappdata, "Microsoft", "Edge", "User Data")),
        ("Edge Beta", os.path.join(localappdata, "Microsoft", "Edge Beta", "User Data")),
        ("EdgeWebView2", os.path.join(localappdata, "Microsoft", "EdgeWebView", "User Data")),
        ("Brave", os.path.join(localappdata, "BraveSoftware", "Brave-Browser", "User Data")),
        ("Vivaldi", os.path.join(localappdata, "Vivaldi", "User Data")),
        ("Chromium", os.path.join(localappdata, "Chromium", "User Data")),
    ]
    cache_subdirs = [
        "Cache",
        "Code Cache",
        "GPUCache",
        "DawnCache",
        "DawnGraphiteCache",
        "DawnWebGPUCache",
        "GrShaderCache",
        "Media Cache",
        "System Cache",
        os.path.join("Service Worker", "CacheStorage"),
        os.path.join("Service Worker", "ScriptCache"),
        "JumpListIconsRecentClosed",
        "JumpListIconsMostVisited",
    ]
    history_names = (
        "History",
        "History-journal",
        "Visited Links",
        "Top Sites",
        "Top Sites-journal",
        "Network Action Predictor",
        "Network Action Predictor-journal",
        "Shortcuts",
        "Shortcuts-journal",
    )
    cookie_relpaths = (
        os.path.join("Network", "Cookies"),
        os.path.join("Network", "Cookies-journal"),
        "Cookies",
        "Cookies-journal",
    )
    session_files = ("Current Session", "Current Tabs", "Last Session", "Last Tabs")

    def _collect_chromium_profile(label: str, prof_dir: str, collect_privacy: bool = True) -> None:
        for sub in cache_subdirs:
            p = os.path.join(prof_dir, sub)
            if os.path.isdir(p):
                caches.append((label, p))
        if not collect_privacy:
            return
        for hf in history_names:
            hp = os.path.join(prof_dir, hf)
            if os.path.isfile(hp):
                histories.append((label, hp))
        for cf in cookie_relpaths:
            cp = os.path.join(prof_dir, cf)
            if os.path.isfile(cp):
                cookies.append((label, cp))
        sess_dir = os.path.join(prof_dir, "Sessions")
        if os.path.isdir(sess_dir):
            sessions.append((label, sess_dir, True))
        for sf in session_files:
            sp = os.path.join(prof_dir, sf)
            if os.path.isfile(sp):
                sessions.append((label, sp, False))

    for browser_name, user_data in chromium_browsers:
        if not os.path.isdir(user_data):
            continue
        is_webview = browser_name == "EdgeWebView2"
        for root_cache in ("ShaderCache", "GrShaderCache", "GraphiteDawnCache"):
            rc = os.path.join(user_data, root_cache)
            if os.path.isdir(rc):
                caches.append((f"{browser_name} ({root_cache})", rc))
        try:
            with os.scandir(user_data) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False) and (
                        entry.name == "Default"
                        or entry.name.startswith("Profile ")
                        or entry.name == "Guest Profile"
                    ):
                        _collect_chromium_profile(
                            f"{browser_name} [{entry.name}]",
                            entry.path,
                            collect_privacy=not is_webview,
                        )
        except OSError:
            pass

    # Opera & Opera GX : cache dans LocalAppData, profil/historique/cookies/sessions dans AppData
    for op_label, op_folder in (("Opera", "Opera Stable"), ("Opera GX", "Opera GX Stable")):
        for base_root in (os.path.join(localappdata, "Opera Software", op_folder), os.path.join(appdata, "Opera Software", op_folder)):
            if not os.path.isdir(base_root):
                continue
            _collect_chromium_profile(op_label, base_root, collect_privacy=True)
            try:
                with os.scandir(base_root) as it:
                    for entry in it:
                        if entry.is_dir(follow_symlinks=False) and (
                            entry.name == "Default" or entry.name.startswith("Profile ")
                        ):
                            _collect_chromium_profile(f"{op_label} [{entry.name}]", entry.path, collect_privacy=True)
            except OSError:
                pass

    # Firefox et dérivés Gecko
    # Note : NE JAMAIS supprimer places.sqlite directement car il contient les favoris/marque-pages Firefox !
    gecko_browsers = [
        ("Firefox", os.path.join(localappdata, "Mozilla", "Firefox", "Profiles"), os.path.join(appdata, "Mozilla", "Firefox", "Profiles")),
        ("LibreWolf", os.path.join(localappdata, "LibreWolf", "Profiles"), os.path.join(appdata, "LibreWolf", "Profiles")),
        ("Waterfox", os.path.join(localappdata, "Waterfox", "Profiles"), os.path.join(appdata, "Waterfox", "Profiles")),
    ]
    for g_name, g_local, g_roaming in gecko_browsers:
        if os.path.isdir(g_local):
            try:
                with os.scandir(g_local) as it:
                    for entry in it:
                        if entry.is_dir(follow_symlinks=False):
                            for sub in ("cache2", "startupCache", "thumbnails", "jumpListCache", "shader-cache"):
                                p = os.path.join(entry.path, sub)
                                if os.path.isdir(p):
                                    caches.append((f"{g_name} [{entry.name}]", p))
            except OSError:
                pass
        if os.path.isdir(g_roaming):
            try:
                with os.scandir(g_roaming) as it:
                    for entry in it:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        prof_lbl = f"{g_name} [{entry.name}]"
                        for hf in ("formhistory.sqlite", "webappsstore.sqlite", "downloads.sqlite", "netpredictions.sqlite"):
                            hp = os.path.join(entry.path, hf)
                            if os.path.isfile(hp):
                                histories.append((prof_lbl, hp))
                        for cf in ("cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm"):
                            cp = os.path.join(entry.path, cf)
                            if os.path.isfile(cp):
                                cookies.append((prof_lbl, cp))
                        s_file = os.path.join(entry.path, "sessionstore.jsonlz4")
                        if os.path.isfile(s_file):
                            sessions.append((prof_lbl, s_file, False))
                        s_bak = os.path.join(entry.path, "sessionstore-backups")
                        if os.path.isdir(s_bak):
                            sessions.append((prof_lbl, s_bak, True))
            except OSError:
                pass

    return _BrowserTargets(caches, histories, cookies, sessions)


def _discover_browser_dirs(localappdata: str, appdata: str) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]]]:
    """Compatibilité ascendante : retourne (cache_dirs, history_files)."""
    targets = _discover_browser_targets(localappdata, appdata)
    return targets.cache_dirs, targets.history_files


def _discover_app_caches(localappdata: str, appdata: str) -> List[Tuple[str, str]]:
    """Découvre les dossiers de cache d'applications populaires (Electron, jeux, GPU, créa)."""
    electron_roots = [
        ("Discord", os.path.join(appdata, "discord")),
        ("Discord Canary", os.path.join(appdata, "discordcanary")),
        ("Discord PTB", os.path.join(appdata, "discordptb")),
        ("VS Code", os.path.join(appdata, "Code")),
        ("VS Code Insiders", os.path.join(appdata, "Code - Insiders")),
        ("Slack", os.path.join(appdata, "Slack")),
        ("Teams", os.path.join(appdata, "Microsoft", "Teams")),
        ("Postman", os.path.join(appdata, "Postman")),
        ("Figma", os.path.join(appdata, "Figma")),
        ("GitHub Desktop", os.path.join(appdata, "GitHub Desktop")),
        ("Notion", os.path.join(appdata, "Notion")),
        ("Obsidian", os.path.join(appdata, "obsidian")),
        ("Canva", os.path.join(appdata, "Canva")),
    ]
    electron_cache_subs = (
        "Cache",
        "Code Cache",
        "GPUCache",
        "CachedData",
        "CachedExtensionVSIXs",
        "DawnCache",
        "DawnGraphiteCache",
        "GrShaderCache",
        "ShaderCache",
    )

    found: List[Tuple[str, str]] = []
    for app_label, root in electron_roots:
        if not os.path.isdir(root):
            continue
        for sub in electron_cache_subs:
            p = os.path.join(root, sub)
            if os.path.isdir(p):
                found.append((f"{app_label} ({sub})", p))

    direct_targets = [
        ("Spotify Data", os.path.join(localappdata, "Spotify", "Data")),
        ("Spotify Storage", os.path.join(localappdata, "Spotify", "Storage")),
        ("Spotify Cache", os.path.join(localappdata, "Spotify", "Browser", "Cache")),
        ("Spotify GPUCache", os.path.join(localappdata, "Spotify", "Browser", "GPUCache")),
        ("Steam HTML Cache", os.path.join(localappdata, "Steam", "htmlcache")),
        ("Epic Games WebCache", os.path.join(localappdata, "EpicGamesLauncher", "Saved", "webcache")),
        ("Epic Games WebCache4430", os.path.join(localappdata, "EpicGamesLauncher", "Saved", "webcache_4430")),
        ("Epic Games WebCache4147", os.path.join(localappdata, "EpicGamesLauncher", "Saved", "webcache_4147")),
        ("Battle.net Cache", os.path.join(localappdata, "Battle.net", "Cache")),
        ("EA App Cache", os.path.join(localappdata, "Electronic Arts", "EA Desktop", "cache")),
        ("New Teams WebView", os.path.join(localappdata, "Packages", "MSTeams_8wekyb3d8bbwe", "LocalCache", "Microsoft", "MSTeams", "EBWebView", "Default", "Cache")),
        ("Zoom WebView Cache", os.path.join(appdata, "Zoom", "data", "WebView2")),
        ("DirectX Shader Cache", os.path.join(localappdata, "D3DSCache")),
        ("NVIDIA DXCache", os.path.join(localappdata, "NVIDIA", "DXCache")),
        ("NVIDIA GLCache", os.path.join(localappdata, "NVIDIA", "GLCache")),
        ("NVIDIA NV_Cache", os.path.join(localappdata, "NVIDIA Corporation", "NV_Cache")),
        ("AMD DxCache", os.path.join(localappdata, "AMD", "DxCache")),
        ("AMD GLCache", os.path.join(localappdata, "AMD", "GLCache")),
    ]
    for label, p in direct_targets:
        if os.path.isdir(p):
            found.append((label, p))
    return found


def _discover_uwp_caches(localappdata: str) -> List[Tuple[str, str]]:
    """Découvre les dossiers temporaires et caches Store/Xbox/UWP accessibles sans toucher aux sauvegardes."""
    targets: List[Tuple[str, str]] = []
    pkg_root = os.path.join(localappdata, "Packages")
    if os.path.isdir(pkg_root):
        try:
            with os.scandir(pkg_root) as it:
                for entry in it:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    pkg_short = entry.name.split("_", 1)[0]
                    for sub, sub_lbl in (
                        ("TempState", "TempState"),
                        (os.path.join("AC", "Temp"), "AC\\Temp"),
                        (os.path.join("AC", "INetCache"), "AC\\INetCache"),
                        (os.path.join("LocalCache", "Local", "Microsoft", "Windows", "INetCache"), "LocalCache\\INetCache"),
                    ):
                        sp = os.path.join(entry.path, sub)
                        if os.path.isdir(sp):
                            targets.append((f"{pkg_short} ({sub_lbl})", sp))
        except OSError:
            pass

    for lbl, p in (
        ("Xbox Live Cache", os.path.join(localappdata, "Microsoft", "XboxLive", "Cache")),
        ("Gaming Services Cache", os.path.join(localappdata, "Microsoft", "GamingServices", "Cache")),
        ("Windows Store Cache", os.path.join(localappdata, "Microsoft", "WindowsStore", "Cache")),
    ):
        if os.path.isdir(p):
            targets.append((lbl, p))

    return targets


def _tokenize_app_name(text: str, out_tokens: Set[str]) -> None:
    for tok in re.split(r"[\s\-_./\\()]+", text.lower()):
        if len(tok) >= 3:
            out_tokens.add(tok)


def _collect_installed_app_tokens() -> Tuple[Set[str], Set[str]]:
    """
    Collecte les binaires (.exe) et tokens d'applications réellement installées
    (Registre Uninstall + InstallLocation/DisplayIcon + Program Files + LocalAppData\\Programs
    + Windows\\SystemApps + WindowsApps + UWP Packages + Menu Démarrer + PATH)
    afin d'éviter les faux positifs Prefetch et résidus AppData.
    """
    exe_stems: Set[str] = set(_SYSTEM_PREFETCH_STEMS)
    app_tokens: Set[str] = set()
    install_dirs: List[str] = []

    if os.name == "nt":
        roots = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ),
        ]
        for hive, subkey, access in roots:
            try:
                with winreg.OpenKey(hive, subkey, 0, access) as key:
                    count = winreg.QueryInfoKey(key)[0]
                    for idx in range(count):
                        try:
                            sk_name = winreg.EnumKey(key, idx)
                            with winreg.OpenKey(key, sk_name, 0, access) as sk:
                                for vname in ("DisplayName", "Publisher", "InstallLocation", "DisplayIcon"):
                                    try:
                                        val, _ = winreg.QueryValueEx(sk, vname)
                                        if not isinstance(val, str) or not val.strip():
                                            continue
                                        if vname in ("DisplayName", "Publisher"):
                                            _tokenize_app_name(val, app_tokens)
                                        elif vname == "InstallLocation":
                                            loc = os.path.expandvars(val.strip().strip('"'))
                                            if os.path.isdir(loc):
                                                install_dirs.append(loc)
                                                _tokenize_app_name(os.path.basename(loc.rstrip("\\/")), app_tokens)
                                        elif vname == "DisplayIcon":
                                            icon_p = val.split(",")[0].strip().strip('"')
                                            if icon_p.lower().endswith(".exe"):
                                                exe_stems.add(os.path.splitext(os.path.basename(icon_p).lower())[0])
                                    except OSError:
                                        pass
                        except OSError:
                            pass
            except OSError:
                pass

    sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
    win = os.environ.get("WINDIR", "C:\\Windows")
    userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
    localappdata = os.environ.get("LOCALAPPDATA", os.path.join(userprofile, "AppData", "Local"))
    appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))

    scan_bases = [
        (os.environ.get("ProgramFiles", os.path.join(sys_drive, "Program Files")), 3),
        (os.environ.get("ProgramFiles(x86)", os.path.join(sys_drive, "Program Files (x86)")), 3),
        (os.path.join(localappdata, "Programs"), 3),
        (os.path.join(localappdata, "Microsoft", "WindowsApps"), 1),
        (os.path.join(win, "SystemApps"), 2),
        (os.path.join(win, "System32"), 1),
        (win, 1),
    ]
    for loc in install_dirs[:120]:
        scan_bases.append((loc, 2))

    def _scan_exes(base_dir: str, cur_depth: int, max_d: int) -> None:
        if cur_depth > max_d or not os.path.isdir(base_dir):
            return
        try:
            with os.scandir(base_dir) as it:
                for entry in it:
                    lname = entry.name.lower()
                    if entry.is_dir(follow_symlinks=False):
                        _tokenize_app_name(lname, app_tokens)
                        if cur_depth < max_d:
                            _scan_exes(entry.path, cur_depth + 1, max_d)
                    elif entry.is_file(follow_symlinks=False) and lname.endswith(".exe"):
                        exe_stems.add(os.path.splitext(lname)[0])
        except OSError:
            pass

    for base_path, max_d in scan_bases:
        _scan_exes(base_path, 1, max_d)

    # Packages UWP & Menu Démarrer (tokens noms d'applications installées)
    pkg_dir = os.path.join(localappdata, "Packages")
    if os.path.isdir(pkg_dir):
        try:
            with os.scandir(pkg_dir) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        _tokenize_app_name(entry.name.split("_", 1)[0], app_tokens)
        except OSError:
            pass

    programdata = os.environ.get("PROGRAMDATA", os.path.join(sys_drive, "ProgramData"))
    for sm_dir in (
        os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs"),
        os.path.join(programdata, "Microsoft", "Windows", "Start Menu", "Programs"),
    ):
        if os.path.isdir(sm_dir):
            try:
                with os.scandir(sm_dir) as it:
                    for entry in it:
                        _tokenize_app_name(os.path.splitext(entry.name)[0], app_tokens)
            except OSError:
                pass

    # Jeux installés hors Program Files (bibliothèques Steam secondaires, Epic Games) :
    # leurs sauvegardes dans AppData ne doivent pas passer pour des résidus.
    for game_name in _discover_game_names(programdata):
        _tokenize_app_name(game_name, app_tokens)
        app_tokens.add(re.sub(r"[^a-z0-9]", "", game_name.lower()))

    return exe_stems, app_tokens


_STEAM_PATH_RE = re.compile(r'"path"\s+"([^"]+)"', re.IGNORECASE)


def _discover_game_names(programdata: str) -> List[str]:
    """Liste les noms de jeux Steam (toutes bibliothèques) et Epic Games installés."""
    names: List[str] = []
    steam_roots: List[str] = []
    sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
    for base in (
        os.environ.get("ProgramFiles(x86)", os.path.join(sys_drive, "Program Files (x86)")),
        os.environ.get("ProgramFiles", os.path.join(sys_drive, "Program Files")),
    ):
        steam_roots.append(os.path.join(base, "Steam"))
    if os.name == "nt":
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as key:
                val, _ = winreg.QueryValueEx(key, "SteamPath")
                if isinstance(val, str) and val.strip():
                    steam_roots.insert(0, os.path.normpath(val.strip()))
        except OSError:
            pass

    libraries: List[str] = []
    for root in steam_roots:
        vdf = os.path.join(root, "steamapps", "libraryfolders.vdf")
        if os.path.isfile(vdf):
            libraries.append(root)
            try:
                with open(vdf, "r", encoding="utf-8", errors="replace") as f:
                    for match in _STEAM_PATH_RE.finditer(f.read(1_000_000)):
                        libraries.append(match.group(1).replace("\\\\", "\\"))
            except OSError:
                pass
            break
    seen_libs: Set[str] = set()
    for lib in libraries:
        common = os.path.join(lib, "steamapps", "common")
        key = os.path.normcase(os.path.normpath(common))
        if key in seen_libs or not os.path.isdir(common):
            continue
        seen_libs.add(key)
        try:
            with os.scandir(common) as it:
                names.extend(e.name for e in it if e.is_dir(follow_symlinks=False))
        except OSError:
            pass

    manifests = os.path.join(programdata, "Epic", "EpicGamesLauncher", "Data", "Manifests")
    if os.path.isdir(manifests):
        import json

        try:
            with os.scandir(manifests) as it:
                for entry in it:
                    if not entry.name.lower().endswith(".item"):
                        continue
                    try:
                        with open(entry.path, "r", encoding="utf-8", errors="replace") as f:
                            data = json.load(f)
                        for k in ("DisplayName", "AppName"):
                            v = data.get(k) if isinstance(data, dict) else None
                            if isinstance(v, str) and v.strip():
                                names.append(v.strip())
                        loc = data.get("InstallLocation") if isinstance(data, dict) else None
                        if isinstance(loc, str) and loc.strip():
                            names.append(os.path.basename(loc.strip().rstrip("\\/")))
                    except (OSError, ValueError):
                        continue
        except OSError:
            pass
    return names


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
        self._self_prefixes = _build_self_prefixes()
        self._user_shell_roots: Set[str] = set()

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

    # ── Garde-fous ───────────────────────────────────────────

    @staticmethod
    def _matches_prefix(norm_lower: str, prefixes: Tuple[str, ...]) -> bool:
        for p in prefixes:
            if norm_lower == p:
                return True
            sub_prefix = p if p.endswith("\\") else p + "\\"
            if norm_lower.startswith(sub_prefix):
                return True
        return False

    def _is_excluded(self, norm_lower: str, excluded_prefixes: Tuple[str, ...]) -> bool:
        return self._matches_prefix(norm_lower, excluded_prefixes)

    def _is_protected(self, norm_lower: str) -> bool:
        return self._matches_prefix(norm_lower, self._protected_prefixes)

    def _is_runtime_prefix(self, norm_lower: str) -> bool:
        return self._matches_prefix(norm_lower, self._runtime_prefixes)

    @staticmethod
    def _entry_flags(entry: os.DirEntry) -> Tuple[Optional[os.stat_result], bool, bool]:
        try:
            st = entry.stat(follow_symlinks=False)
            attrs = getattr(st, "st_file_attributes", 0)
            is_reparse = bool(attrs & _FILE_ATTR_REPARSE_POINT) or entry.is_symlink()
            is_cloud = bool(attrs & _CLOUD_ONLY_MASK)
            return st, is_reparse, is_cloud
        except (PermissionError, OSError):
            return None, False, False

    def _estimate_dir_size(
        self,
        root: str,
        max_depth: int = 8,
        max_entries: int = 80000,
        timeout_sec: float = 4.0,
    ) -> Tuple[int, bool]:
        """Estime rapidement la taille d'un répertoire (ex. Windows.old) sans suivre de liens."""
        total = 0
        seen_entries = 0
        deadline = time.monotonic() + timeout_sec
        truncated = False
        stack: List[Tuple[str, int]] = [(root, 0)]

        while stack:
            if self._cancel_event.is_set() or time.monotonic() > deadline:
                truncated = True
                break
            cur_dir, depth = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        seen_entries += 1
                        if seen_entries > max_entries or self._cancel_event.is_set() or time.monotonic() > deadline:
                            truncated = True
                            break
                        st, is_reparse, is_cloud = self._entry_flags(entry)
                        if st is None or is_reparse:
                            continue
                        mode = st.st_mode
                        if stat.S_ISDIR(mode):
                            if depth < max_depth:
                                stack.append((entry.path, depth + 1))
                        elif stat.S_ISREG(mode) and not is_cloud:
                            total += st.st_size
            except (PermissionError, OSError):
                self.permission_skipped += 1
                continue
            if truncated:
                break

        return total, truncated

    def _dir_activity(
        self,
        root: str,
        max_depth: int = 4,
        max_entries: int = 3000,
        timeout_sec: float = 0.25,
    ) -> Tuple[int, float, bool]:
        """Retourne (taille, mtime le plus récent, contient des sauvegardes de jeu/profils)."""
        total = 0
        newest = 0.0
        has_saves = False
        seen_entries = 0
        deadline = time.monotonic() + timeout_sec
        stack: List[Tuple[str, int]] = [(root, 0)]
        while stack and not self._cancel_event.is_set() and time.monotonic() <= deadline:
            cur_dir, depth = stack.pop()
            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        seen_entries += 1
                        if seen_entries > max_entries:
                            return total, newest, has_saves
                        st, is_reparse, is_cloud = self._entry_flags(entry)
                        if st is None or is_reparse:
                            continue
                        lname = entry.name.lower()
                        if stat.S_ISDIR(st.st_mode):
                            if lname in _SAVE_HINT_NAMES:
                                has_saves = True
                            if depth < max_depth:
                                stack.append((entry.path, depth + 1))
                        elif stat.S_ISREG(st.st_mode):
                            newest = max(newest, st.st_mtime)
                            if lname.endswith(_SAVE_HINT_EXTS):
                                has_saves = True
                            if not is_cloud:
                                total += st.st_size
            except (PermissionError, OSError):
                continue
        return total, newest, has_saves

    def _add_detection(
        self,
        path: str,
        st: Optional[os.stat_result],
        cat_id: str,
        reason: str,
        is_dir: bool = False,
        extra: str = "",
        cfg: Optional[AppConfig] = None,
        override_size: Optional[int] = None,
        user_tree: bool = False,
    ) -> bool:
        if cfg and not cfg.is_category_enabled(cat_id):
            return False

        norm = os.path.normcase(os.path.normpath(path))
        if norm in self._seen_paths:
            return False
        self._seen_paths.add(norm)

        meta = CATEGORY_MAP[cat_id]
        if override_size is not None:
            size = override_size
        else:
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
        if user_tree and item.selected and cat_id in _USER_TREE_REVIEW_CATEGORIES:
            # Dans un dossier personnel, un « petit » déchet peut être un document : ne jamais
            # le cocher d'office (ni le nettoyer en mode --auto-clean) si le conseiller hésite.
            from pcmopping.core.ai_advisor import advise_file

            if advise_file(item).verdict == "Important — Conserver":
                item.selected = False
        self.results.append(item)
        self.total_size += size
        self.files_detected += 1
        self.current_file = path
        return True

    # ── Orchestrateur ────────────────────────────────────────

    def _worker(self, mode: str, custom_paths: List[str], cfg: AppConfig) -> None:
        t0 = time.time()
        excluded_list = [os.path.normcase(os.path.normpath(p)) for p in cfg.excluded_paths if p]
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
        win_old_norm = os.path.normcase(os.path.normpath(os.path.join(sys_drive, "Windows.old")))

        now = time.time()
        unused_cutoff = now - cfg.unused_days * 86400
        installer_cutoff = now - cfg.old_installer_days * 86400
        large_threshold = cfg.large_file_mb * 1024 * 1024

        userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
        appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))
        shell_folders = _resolve_user_shell_folders(userprofile, appdata)
        downloads_dir = os.path.normcase(os.path.normpath(shell_folders["Downloads"]))
        dup_candidates: Dict[int, List[Tuple[str, os.stat_result]]] = defaultdict(list)
        # Racines personnelles : un .exe posé sur le Bureau ou dans Téléchargements n'en fait
        # pas un « dossier d'application » (sinon toute la racine serait ignorée).
        self._user_shell_roots = {
            os.path.normcase(os.path.normpath(p))
            for p in (
                userprofile,
                shell_folders["Desktop"],
                shell_folders["Documents"],
                shell_folders["Downloads"],
                os.path.join(userprofile, "Desktop"),
                os.path.join(userprofile, "Documents"),
                os.path.join(userprofile, "Downloads"),
            )
            if p
        }

        try:
            if mode in ("quick", "user_profile", "full"):
                self.phase_label = "Analyse des caches, journaux, navigateurs et applications…"
                self._scan_targeted_zones(cfg, tuple(excluded_list), now, mode, shell_folders)

            if self._cancel_event.is_set():
                self.was_cancelled = True
                return

            roots: List[str] = []
            if mode == "user_profile":
                roots = [userprofile]
                # Inclure les dossiers redirigés hors %USERPROFILE% si différents (ex. autre lecteur)
                up_norm = os.path.normcase(os.path.normpath(userprofile))
                for sf_path in (shell_folders["Desktop"], shell_folders["Documents"], shell_folders["Downloads"]):
                    sf_norm = os.path.normcase(os.path.normpath(sf_path))
                    if sf_norm != up_norm and not sf_norm.startswith(up_norm + "\\") and os.path.isdir(sf_path):
                        roots.append(sf_path)
            elif mode == "full":
                roots = get_local_drives()
                # Éviter de re-parcourir Windows.old en mode complet (déjà traité par windows_old)
                if win_old_norm not in excluded_list:
                    excluded_list.append(win_old_norm)
            elif mode == "custom":
                seen_roots: Set[str] = set()
                for p in custom_paths:
                    if p and os.path.exists(p):
                        np = os.path.normcase(os.path.normpath(p))
                        if np not in seen_roots:
                            seen_roots.add(np)
                            roots.append(p)

            excluded_prefixes = tuple(excluded_list)

            if roots:
                self.phase_label = "Inspection approfondie des fichiers du poste…"
                total_roots = len(roots)
                for idx, root in enumerate(roots):
                    if self._cancel_event.is_set():
                        break
                    base_prog = 0.28 if mode != "custom" else 0.0
                    span = (0.52 if cfg.detect_duplicates else 0.70) if mode != "custom" else (0.75 if cfg.detect_duplicates else 0.98)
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

            if dup_candidates and cfg.detect_duplicates and cfg.is_category_enabled("duplicate_files"):
                self.phase_label = "Recherche des fichiers en double (SHA-256)…"
                self.current_category_name = CATEGORY_MAP["duplicate_files"].name
                self.current_category_icon = CATEGORY_MAP["duplicate_files"].icon
                self.progress = 0.84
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

    # ── Zones ciblées ────────────────────────────────────────

    def _scan_targeted_zones(
        self,
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
        now: float,
        mode: str,
        shell_folders: Dict[str, str],
    ) -> None:
        temp = os.environ.get("TEMP", "")
        tmp = os.environ.get("TMP", "")
        userprofile = os.environ.get("USERPROFILE", os.path.expanduser("~"))
        localappdata = os.environ.get("LOCALAPPDATA", os.path.join(userprofile, "AppData", "Local"))
        appdata = os.environ.get("APPDATA", os.path.join(userprofile, "AppData", "Roaming"))
        programdata = os.environ.get("PROGRAMDATA", "C:\\ProgramData")
        windir = os.environ.get("WINDIR", "C:\\Windows")
        sys_drive = os.environ.get("SystemDrive", "C:") + "\\"

        exe_stems, app_tokens = _collect_installed_app_tokens()

        zones: List[Tuple[str, str, str, int, Optional[Tuple[str, ...]]]] = []

        # Temp (dédupliqué par chemin normalisé)
        temp_candidates = [
            temp,
            tmp,
            os.path.join(windir, "Temp"),
            os.path.join(windir, "SystemTemp"),
            os.path.join(localappdata, "Microsoft", "Windows", "INetCache"),
            os.path.join(localappdata, "SquirrelTemp"),
        ]
        seen_zone_dirs: Set[str] = set()
        for p in temp_candidates:
            if not p or not os.path.isdir(p):
                continue
            np = os.path.normcase(os.path.normpath(p))
            if np not in seen_zone_dirs:
                seen_zone_dirs.add(np)
                zones.append(("system_temp", "Fichiers temporaires", p, 5, None))

        # Navigateurs (Caches, Historique, Cookies, Sessions)
        b_targets = _discover_browser_targets(localappdata, appdata)
        for label, p in b_targets.cache_dirs:
            zones.append(("browser_cache", f"Cache {label}", p, 6, None))

        # Caches d'applications (Electron, jeux, shaders GPU)
        for label, p in _discover_app_caches(localappdata, appdata):
            zones.append(("app_caches", label, p, 5, None))

        # Caches UWP / Windows Store / Xbox
        for label, p in _discover_uwp_caches(localappdata):
            zones.append(("uwp_cache", label, p, 5, None))

        # Logs
        for p in [
            os.path.join(windir, "Logs"),
            os.path.join(windir, "debug"),
            os.path.join(localappdata, "Microsoft", "Windows", "DeliveryOptimization", "Logs"),
            os.path.join(windir, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Logs"),
            os.path.join(programdata, "USOShared", "Logs"),
        ]:
            if os.path.isdir(p):
                zones.append(("log_files", "Journaux Windows", p, 4, (".log", ".etl", ".old")))

        # Crash dumps
        for p in [
            os.path.join(localappdata, "CrashDumps"),
            os.path.join(windir, "Minidump"),
            os.path.join(windir, "LiveKernelReports"),
            os.path.join(localappdata, "Microsoft", "Windows", "WER"),
            os.path.join(programdata, "Microsoft", "Windows", "WER"),
        ]:
            if os.path.isdir(p):
                zones.append(("crash_dumps", "Rapports d'erreurs", p, 4, None))

        # Miniatures
        explorer_dir = os.path.join(localappdata, "Microsoft", "Windows", "Explorer")
        if os.path.isdir(explorer_dir):
            zones.append(("thumbnails", "Cache miniatures Windows", explorer_dir, 1, ("thumbcache_", "iconcache_")))

        # Caches paquets & Dev
        for label, p in [
            ("pip", os.path.join(localappdata, "pip", "cache")),
            ("pip", os.path.join(localappdata, "pip", "Cache")),
            ("uv", os.path.join(localappdata, "uv", "cache")),
            ("npm", os.path.join(appdata, "npm-cache")),
            ("npm", os.path.join(localappdata, "npm-cache")),
            ("yarn", os.path.join(localappdata, "Yarn", "Cache")),
            ("yarn", os.path.join(appdata, "Yarn", "Cache")),
            ("pnpm", os.path.join(localappdata, "pnpm-store")),
            ("pnpm", os.path.join(localappdata, "pnpm", "store")),
            ("NuGet", os.path.join(localappdata, "NuGet", "v3-cache")),
            ("NuGet", os.path.join(localappdata, "NuGet", "plugins-cache")),
            ("Composer", os.path.join(localappdata, "Composer", "files")),
            ("Composer", os.path.join(localappdata, "Composer", "repo")),
            ("Jedi", os.path.join(localappdata, "Jedi")),
            ("Go build", os.path.join(localappdata, "go-build")),
            ("ruff", os.path.join(localappdata, "ruff", "cache")),
            ("bun", os.path.join(userprofile, ".bun", "install", "cache")),
        ]:
            if os.path.isdir(p):
                np = os.path.normcase(os.path.normpath(p))
                if np not in seen_zone_dirs:
                    seen_zone_dirs.add(np)
                    zones.append(("package_cache", f"Cache {label}", p, 6, None))

        # Windows Update & Delivery Optimization
        wu_dir = os.path.join(windir, "SoftwareDistribution", "Download")
        if os.path.isdir(wu_dir):
            zones.append(("windows_update", "Cache Windows Update", wu_dir, 5, None))

        for do_dir in (
            os.path.join(windir, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
            os.path.join(programdata, "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
            os.path.join(windir, "SoftwareDistribution", "DeliveryOptimization"),
            os.path.join(localappdata, "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
        ):
            if os.path.isdir(do_dir):
                zones.append(("delivery_optimization", "Cache Delivery Optimization", do_dir, 5, None))

        # Téléchargements ActiveX hérités (NE JAMAIS toucher Windows\Installer\$PatchCache$)
        dl_pf_dir = os.path.join(windir, "Downloaded Program Files")
        if os.path.isdir(dl_pf_dir):
            zones.append(("installer_cache", "Anciens contrôles téléchargés Windows", dl_pf_dir, 2, None))

        # Dossiers de raccourcis (résolus via User Shell Folders + dédupliqués)
        raw_shortcut_dirs = [
            shell_folders["Desktop"],
            os.path.join(userprofile, "Desktop"),
            shell_folders["Start Menu"],
            shell_folders["Recent"],
            os.path.join(appdata, "Microsoft", "Internet Explorer", "Quick Launch"),
        ]
        shortcut_dirs: List[str] = []
        seen_sdirs: Set[str] = set()
        for sd in raw_shortcut_dirs:
            if sd:
                nsd = os.path.normcase(os.path.normpath(sd))
                if nsd not in seen_sdirs:
                    seen_sdirs.add(nsd)
                    shortcut_dirs.append(sd)

        total_steps = len(zones) + len(shortcut_dirs) + 4
        done = 0

        for cat_id, reason_prefix, root, max_d, filter_hint in zones:
            if self._cancel_event.is_set():
                return
            meta = CATEGORY_MAP[cat_id]
            self.current_category_name = meta.name
            self.current_category_icon = meta.icon
            done += 1
            max_p = 0.90 if mode == "quick" else 0.25
            self.progress = (done / max(1, total_steps)) * max_p
            if cfg.is_category_enabled(cat_id):
                self._scan_zone_dir(root, cat_id, reason_prefix, cfg, excluded_prefixes, 0, max_d, filter_hint)

        # Fichiers navigateurs optionnels (Historique, Cookies, Sessions)
        self._scan_browser_privacy_targets(b_targets, cfg, excluded_prefixes)

        # Prefetch (distingue orphelins vs actifs)
        done += 1
        prefetch_dir = os.path.join(windir, "Prefetch")
        if os.path.isdir(prefetch_dir) and (cfg.is_category_enabled("prefetch") or cfg.is_category_enabled("orphan_prefetch")):
            self._scan_prefetch(prefetch_dir, exe_stems, cfg, excluded_prefixes)

        # Windows.old (avec estimation réelle de taille)
        done += 1
        win_old = os.path.join(sys_drive, "Windows.old")
        if os.path.isdir(win_old) and cfg.is_category_enabled("windows_old"):
            win_old_norm = os.path.normcase(os.path.normpath(win_old))
            if not self._is_excluded(win_old_norm, excluded_prefixes):
                try:
                    st = os.lstat(win_old)
                    attrs = getattr(st, "st_file_attributes", 0)
                    if not (attrs & _FILE_ATTR_REPARSE_POINT):
                        est_size, truncated = self._estimate_dir_size(win_old, max_depth=8, max_entries=80000, timeout_sec=4.0)
                        suffix = " (estimation partielle)" if truncated else ""
                        self._add_detection(
                            win_old,
                            st,
                            "windows_old",
                            f"Ancienne sauvegarde de mise à niveau Windows.old{suffix}",
                            is_dir=True,
                            cfg=cfg,
                            override_size=est_size,
                        )
                except OSError:
                    pass

        # Résidus potentiels d'apps désinstallées dans AppData
        done += 1
        if cfg.detect_app_remnants and cfg.is_category_enabled("app_remnants"):
            self._scan_app_remnants(localappdata, appdata, app_tokens, now, cfg, excluded_prefixes)

        # Raccourcis fantômes & récents
        for sdir in shortcut_dirs:
            if self._cancel_event.is_set():
                return
            done += 1
            if not os.path.isdir(sdir):
                continue
            self.current_category_name = CATEGORY_MAP["ghost_shortcuts"].name
            self.current_category_icon = CATEGORY_MAP["ghost_shortcuts"].icon
            self._scan_shortcuts_dir(sdir, cfg, excluded_prefixes, 0, 4)

        # En mode quick, inspection rapide des dossiers utilisateur courants (résolus & dédupliqués)
        if mode == "quick":
            quick_roots: List[str] = []
            seen_q: Set[str] = set()
            for qdir in (
                shell_folders["Downloads"],
                shell_folders["Desktop"],
                shell_folders["Documents"],
                os.path.join(userprofile, "Downloads"),
                os.path.join(userprofile, "Desktop"),
                os.path.join(userprofile, "Documents"),
            ):
                if qdir and os.path.isdir(qdir):
                    nq = os.path.normcase(os.path.normpath(qdir))
                    if nq not in seen_q:
                        seen_q.add(nq)
                        quick_roots.append(qdir)

            for qdir in quick_roots:
                if not self._cancel_event.is_set():
                    self._walk_tree(
                        root=qdir,
                        cfg=cfg,
                        excluded_prefixes=excluded_prefixes,
                        now=now,
                        unused_cutoff=now - cfg.unused_days * 86400,
                        installer_cutoff=now - cfg.old_installer_days * 86400,
                        large_threshold=cfg.large_file_mb * 1024 * 1024,
                        downloads_dir=os.path.normcase(os.path.normpath(shell_folders["Downloads"])),
                        dup_candidates=None,
                        depth=0,
                        max_depth=4,
                        allow_deep_user_rules=True,
                        respect_runtime_prefixes=True,
                    )

    def _scan_browser_privacy_targets(
        self,
        b_targets: _BrowserTargets,
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
    ) -> None:
        if cfg.is_category_enabled("browser_history"):
            for label, hpath in b_targets.history_files:
                if self._cancel_event.is_set():
                    return
                if self._is_excluded(os.path.normcase(os.path.normpath(hpath)), excluded_prefixes):
                    continue
                try:
                    st = os.lstat(hpath)
                    attrs = getattr(st, "st_file_attributes", 0)
                    if not (attrs & (_FILE_ATTR_REPARSE_POINT | _CLOUD_ONLY_MASK)):
                        self._add_detection(hpath, st, "browser_history", f"Historique navigation {label}", cfg=cfg)
                except OSError:
                    pass

        if cfg.is_category_enabled("browser_cookies"):
            for label, cpath in b_targets.cookie_files:
                if self._cancel_event.is_set():
                    return
                if self._is_excluded(os.path.normcase(os.path.normpath(cpath)), excluded_prefixes):
                    continue
                try:
                    st = os.lstat(cpath)
                    attrs = getattr(st, "st_file_attributes", 0)
                    if not (attrs & (_FILE_ATTR_REPARSE_POINT | _CLOUD_ONLY_MASK)):
                        self._add_detection(cpath, st, "browser_cookies", f"Cookies {label}", cfg=cfg)
                except OSError:
                    pass

        if cfg.is_category_enabled("browser_sessions"):
            for label, spath, is_dir in b_targets.session_targets:
                if self._cancel_event.is_set():
                    return
                if is_dir:
                    self._scan_zone_dir(spath, "browser_sessions", f"Session {label}", cfg, excluded_prefixes, 0, 2, None)
                else:
                    if self._is_excluded(os.path.normcase(os.path.normpath(spath)), excluded_prefixes):
                        continue
                    try:
                        st = os.lstat(spath)
                        attrs = getattr(st, "st_file_attributes", 0)
                        if not (attrs & (_FILE_ATTR_REPARSE_POINT | _CLOUD_ONLY_MASK)):
                            self._add_detection(spath, st, "browser_sessions", f"Session {label}", cfg=cfg)
                    except OSError:
                        pass

    def _scan_prefetch(
        self,
        prefetch_dir: str,
        exe_stems: Set[str],
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
    ) -> None:
        norm = os.path.normcase(os.path.normpath(prefetch_dir))
        if self._is_excluded(norm, excluded_prefixes):
            return
        # Prefetch tronque les noms longs autour de 29 caractères
        long_stems = [s for s in exe_stems if len(s) >= 24]
        try:
            with os.scandir(prefetch_dir) as it:
                for entry in it:
                    if self._cancel_event.is_set():
                        return
                    st, is_reparse, is_cloud = self._entry_flags(entry)
                    if st is None:
                        self.permission_skipped += 1
                        continue
                    if is_reparse or is_cloud or not stat.S_ISREG(st.st_mode):
                        continue
                    lname = entry.name.lower()
                    if not lname.endswith(".pf"):
                        continue
                    self.files_traversed += 1
                    # Format Windows Prefetch : APPNAME-HASH.pf
                    stem = lname.rsplit("-", 1)[0]
                    base_exe = stem.removesuffix(".exe")
                    is_known = (
                        not exe_stems
                        or len(base_exe) < 4
                        or base_exe in exe_stems
                        or (len(base_exe) >= 24 and any(s.startswith(base_exe) for s in long_stems))
                    )
                    if not is_known:
                        self._add_detection(
                            entry.path,
                            st,
                            "orphan_prefetch",
                            f"Prefetch fantôme (binaire '{base_exe}.exe' non détecté)",
                            cfg=cfg,
                        )
                    else:
                        self._add_detection(entry.path, st, "prefetch", "Prefetch Windows", cfg=cfg)
        except (PermissionError, OSError):
            self.permission_skipped += 1

    def _scan_app_remnants(
        self,
        localappdata: str,
        appdata: str,
        app_tokens: Set[str],
        now: float,
        cfg: AppConfig,
        excluded_prefixes: Tuple[str, ...],
    ) -> None:
        import shutil

        stale_cutoff = now - 60 * 86400
        recent_app_names: Set[str] = set()
        candidates: List[Tuple[os.DirEntry, os.stat_result, str]] = []

        # Un seul passage os.scandir par racine AppData pour éviter des syscalls redondants
        for base_dir in (localappdata, appdata):
            if not os.path.isdir(base_dir):
                continue
            try:
                with os.scandir(base_dir) as it:
                    for entry in it:
                        if self._cancel_event.is_set():
                            return
                        st, is_reparse, _ = self._entry_flags(entry)
                        if st is None or is_reparse or not stat.S_ISDIR(st.st_mode):
                            continue
                        lname = entry.name.lower()
                        if st.st_mtime > stale_cutoff:
                            recent_app_names.add(lname)
                            continue
                        candidates.append((entry, st, lname))
            except (PermissionError, OSError):
                self.permission_skipped += 1

        for entry, st, lname in candidates:
            if self._cancel_event.is_set():
                return
            if (
                lname in _KNOWN_SYSTEM_APPDATA_NAMES
                or lname in recent_app_names
                or lname.startswith(".")
                or lname.endswith("-updater")
            ):
                continue
            norm = os.path.normcase(os.path.normpath(entry.path))
            if self._is_excluded(norm, excluded_prefixes) or self._is_protected(norm):
                continue
            # Découpage CamelCase + séparateurs (ex: FigmaAgent -> figma, agent)
            expanded = re.sub(r"([a-z])([A-Z])", r"\1 \2", entry.name)
            tokens = {
                t
                for t in re.split(r"[\s\-_.]+", expanded.lower())
                if len(t) >= 3 and t not in ("app", "desktop", "agent", "updater", "helper", "client", "launcher", "software", "limited")
            }
            if not tokens:
                tokens = {t for t in re.split(r"[\s\-_.]+", lname) if len(t) >= 3}
            if tokens & app_tokens or re.sub(r"[^a-z0-9]", "", lname) in app_tokens:
                continue
            if shutil.which(lname) or any(shutil.which(t) for t in tokens if len(t) >= 4):
                continue
            # La date du dossier ne change que si ses enfants directs changent : une app active
            # qui réécrit config\settings.json laisse le dossier racine « ancien ». On vérifie
            # donc le fichier le plus récent du sous-arbre, et la présence de sauvegardes de jeu.
            est_size, newest, has_saves = self._dir_activity(entry.path, max_depth=4, max_entries=3000, timeout_sec=0.25)
            if newest > stale_cutoff or has_saves:
                continue
            self._add_detection(
                entry.path,
                st,
                "app_remnants",
                f"Dossier AppData sans app installée correspondante (modifié : {format_age_days(st.st_mtime, now)})",
                is_dir=True,
                cfg=cfg,
                override_size=est_size,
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
        if self._is_excluded(norm, excluded_prefixes) or self._matches_prefix(norm, self._self_prefixes):
            return
        if depth > 0 and os.path.basename(norm) == ".pcmoppingquarantine":
            return
        try:
            with os.scandir(path) as it:
                for entry in it:
                    if self._cancel_event.is_set():
                        return
                    st, is_reparse, is_cloud = self._entry_flags(entry)
                    if st is None:
                        self.permission_skipped += 1
                        continue
                    if is_reparse:
                        continue
                    mode = st.st_mode
                    if stat.S_ISDIR(mode):
                        self.dirs_traversed += 1
                        self._scan_zone_dir(entry.path, cat_id, reason_prefix, cfg, excluded_prefixes, depth + 1, max_depth, filter_hint)
                    elif stat.S_ISREG(mode):
                        if is_cloud:
                            continue
                        self.files_traversed += 1
                        self.current_file = entry.path
                        lname = entry.name.lower()
                        if filter_hint is not None:
                            if cat_id == "thumbnails":
                                if not lname.startswith(("thumbcache_", "iconcache_")) or not lname.endswith(".db"):
                                    continue
                            elif not lname.endswith(filter_hint):
                                continue
                        actual_cat = cat_id
                        reason = reason_prefix
                        if cat_id == "system_temp":
                            # Fichier temporaire récent = probablement utilisé par un programme
                            # ou un installateur en cours (règle CCleaner « plus de 24 h »).
                            if time.time() - _file_age_reference(st) < _MIN_TEMP_AGE_SEC:
                                continue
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
        is_recent_folder = norm.endswith("\\recent") or "\\recent\\" in norm
        try:
            with os.scandir(path) as it:
                for entry in it:
                    if self._cancel_event.is_set():
                        return
                    st, is_reparse, is_cloud = self._entry_flags(entry)
                    if st is None:
                        self.permission_skipped += 1
                        continue
                    if is_reparse:
                        continue
                    mode = st.st_mode
                    if stat.S_ISDIR(mode):
                        self._scan_shortcuts_dir(entry.path, cfg, excluded_prefixes, depth + 1, max_depth)
                    elif stat.S_ISREG(mode) and entry.name.lower().endswith(".lnk"):
                        if is_cloud:
                            continue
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
        norm_root: Optional[str] = None,
        in_app_dir: bool = False,
        in_project: bool = False,
    ) -> bool:
        if self._cancel_event.is_set():
            return False

        norm = norm_root or os.path.normcase(os.path.normpath(root))
        if self._is_excluded(norm, excluded_prefixes) or self._is_protected(norm):
            return False

        dir_name_lower = os.path.basename(norm).casefold()
        if dir_name_lower in _SKIP_DIR_NAMES_LOWER and (
            depth > 0 or dir_name_lower == ".pcmoppingquarantine"
        ):
            return False

        if depth > max_depth:
            return False

        try:
            with os.scandir(root) as it:
                entries = list(it)
        except (PermissionError, OSError):
            self.permission_skipped += 1
            return False

        self.dirs_traversed += 1
        if not entries:
            return True

        # ── Contexte du dossier ──
        # Projet de développement (dépôt Git, pyproject, package.json…) : son contenu est
        # versionné/attendu, un fichier vide ou « ancien » y est normal.
        # Dossier d'application (contient des .exe/.dll, ex. jeu ou logiciel portable sur D:\) :
        # fichiers vides, journaux et dossiers vides peuvent y être indispensables.
        names_lower = [e.name.lower() for e in entries]
        if not in_project:
            in_project = any(
                n in _PROJECT_MARKER_NAMES or n.endswith(_PROJECT_MARKER_EXTS) for n in names_lower
            )
        if not in_app_dir and norm not in self._user_shell_roots and not (norm.endswith(":\\") or len(norm) <= 3):
            in_app_dir = any(n.endswith(_BINARY_EXTS) for n in names_lower)

        current_in_env = in_env_dir or (depth > 0 and dir_name_lower in _ENV_DIR_NAMES)
        in_runtime_zone = current_in_env or (respect_runtime_prefixes and self._is_runtime_prefix(norm))
        in_dev_cache_dir = dir_name_lower in _DEV_CACHE_DIR_NAMES
        in_downloads = norm == downloads_dir or norm.startswith(downloads_dir + "\\")
        # Zone où seules les règles « structurelles » s'appliquent (caches dev, Thumbs.db, verrous)
        managed_zone = in_runtime_zone or in_app_dir or in_project
        names_set: Optional[Set[str]] = None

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
                continue

            mode = st.st_mode
            if stat.S_ISDIR(mode):
                sub_norm = os.path.normcase(os.path.normpath(entry.path))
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
                    norm_root=sub_norm,
                    in_app_dir=in_app_dir,
                    in_project=in_project,
                )
                if sub_is_empty:
                    empty_child_count += 1
                    sub_base = os.path.basename(sub_norm)
                    if (
                        cfg.detect_empty_dirs
                        and not managed_zone
                        and sub_base not in _PROTECTED_USER_SHELL_NAMES
                        and sub_norm not in self._user_shell_roots
                        and (now - _file_age_reference(st)) >= _MIN_ACTIVE_AGE_SEC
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
                            user_tree=True,
                        )
                continue

            if not stat.S_ISREG(mode):
                continue

            # Ne jamais télécharger ni altérer les placeholders cloud OneDrive
            if is_cloud:
                continue

            self.files_traversed += 1
            self.current_file = entry.path
            fpath = entry.path
            lname = entry.name.lower()

            if lname in _CRITICAL_SYSTEM_FILENAMES or lname.startswith(("ntuser.", "usrclass.")):
                continue

            attrs = getattr(st, "st_file_attributes", 0)
            if (attrs & _FILE_ATTR_SYSTEM) and lname not in _META_JUNK_EXACT:
                continue

            ext = os.path.splitext(lname)[1]
            if (
                ext in _PROTECTED_SENSITIVE_EXTS
                or lname in _PROTECTED_SENSITIVE_NAMES
                or lname.startswith(".env.")
                or ".kdbx" in lname
            ):
                continue

            size = st.st_size
            mtime = st.st_mtime
            atime = getattr(st, "st_atime", mtime)
            age = now - _file_age_reference(st)

            if in_dev_cache_dir:
                self._add_detection(fpath, st, "package_cache", f"Artefact cache dev ({dir_name_lower})", cfg=cfg)
                continue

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

            if lname in _META_JUNK_EXACT:
                self._add_detection(fpath, st, "thumbnails", f"Métadonnée système ({entry.name})", cfg=cfg)
                continue

            # Verrous Office (~$doc.docx, 162 o) et LibreOffice (.~lock.doc#) abandonnés
            if (
                (lname.startswith("~$") or (lname.startswith(".~lock.") and lname.endswith("#")))
                and size <= _MAX_OFFICE_LOCK_SIZE
                and age > _MIN_ACTIVE_AGE_SEC
                and not in_runtime_zone
            ):
                self._add_detection(fpath, st, "ghost_incomplete", "Fichier verrou document abandonné (~$/lock)", cfg=cfg)
                continue

            # Téléchargements incomplets : seulement hors dossiers d'apps/projets, et après 7 jours
            # (un torrent ou un téléchargement navigateur en pause peut être repris).
            if ext in _INCOMPLETE_EXTS:
                if not managed_zone and age > _MIN_INCOMPLETE_AGE_SEC:
                    self._add_detection(
                        fpath,
                        st,
                        "ghost_incomplete",
                        f"Téléchargement incomplet abandonné ({ext}, {format_age_days(_file_age_reference(st), now)})",
                        cfg=cfg,
                    )
                continue

            if ext in _TEMP_EXTS or (lname.startswith("~") and ext in (".tmp", ".wbk")):
                min_age = _MIN_RUNTIME_TEMP_AGE_SEC if in_runtime_zone else _MIN_TEMP_AGE_SEC
                if not (in_app_dir or in_project) and age > min_age:
                    self._add_detection(fpath, st, "system_temp", f"Fichier temporaire ({ext})", cfg=cfg, user_tree=True)
                continue

            if ext in _DUMP_EXTS:
                if not managed_zone and age > _MIN_ACTIVE_AGE_SEC:
                    self._add_detection(fpath, st, "crash_dumps", f"Rapport/dump de crash ({ext})", cfg=cfg, user_tree=True)
                continue

            if ext in _LOG_EXTS:
                if not managed_zone and age > _MIN_ACTIVE_AGE_SEC:
                    self._add_detection(fpath, st, "log_files", f"Fichier journal ({ext})", cfg=cfg, user_tree=True)
                continue

            if in_runtime_zone or not allow_deep_user_rules:
                continue

            if in_app_dir or in_project:
                # Seuls les gros fichiers (catégorie « à vérifier », jamais cochée) restent signalés
                if size >= large_threshold and not in_app_dir:
                    self._add_detection(
                        fpath,
                        st,
                        "large_files",
                        f"Gros fichier de projet ({human_size(size)}, modifié il y a {format_age_days(mtime, now)})",
                        cfg=cfg,
                    )
                continue

            if size == 0:
                if (
                    lname not in _EMPTY_SAFE_NAMES
                    and ext not in _EMPTY_SAFE_EXTS
                    and not lname.startswith(".")
                    and age > _MIN_ACTIVE_AGE_SEC
                ):
                    self._add_detection(fpath, st, "empty_files", "Fichier fantôme vide (0 octet)", cfg=cfg, user_tree=True)
                continue

            if ext in _BACKUP_EXTS:
                # Une sauvegarde n'est « résiduelle » que si l'original existe à côté
                # (rapport.docx.bak + rapport.docx). Seule, c'est peut-être la dernière copie.
                if names_set is None:
                    names_set = set(names_lower)
                original = self._backup_original_name(lname, ext, names_set)
                if original:
                    self._add_detection(
                        fpath,
                        st,
                        "backup_files",
                        f"Sauvegarde résiduelle ({ext}) — original présent : {original}",
                        cfg=cfg,
                        user_tree=True,
                    )
                    continue

            if in_downloads and ext in _INSTALLER_EXTS and mtime < installer_cutoff:
                self._add_detection(
                    fpath,
                    st,
                    "installer_cache",
                    f"Ancien installateur téléchargé ({format_age_days(mtime, now)})",
                    cfg=cfg,
                )
                continue

            if dup_candidates is not None and size >= 1024:
                dup_candidates[size].append((fpath, st))

            if size >= large_threshold:
                self._add_detection(
                    fpath,
                    st,
                    "large_files",
                    f"Gros fichier ({human_size(size)}, modifié il y a {format_age_days(mtime, now)})",
                    cfg=cfg,
                )
                continue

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

    @staticmethod
    def _backup_original_name(lname: str, ext: str, names_set: Set[str]) -> Optional[str]:
        """Retourne le nom du fichier original d'une sauvegarde s'il est présent dans le dossier."""
        stem = lname[: -len(ext)] if ext else lname
        if not stem:
            return None
        # rapport.docx.bak -> rapport.docx ; config.ini.old -> config.ini
        if stem in names_set and stem != lname:
            return stem
        # rapport.bak -> rapport.docx (même nom de base, autre extension non sauvegarde)
        if "." not in stem:
            for name in names_set:
                if name == lname or not name.startswith(stem + "."):
                    continue
                other_ext = name[len(stem):]
                if other_ext.count(".") == 1 and other_ext not in _BACKUP_EXTS:
                    return name
        return None

    # ── Détection de doublons exacts ─────────────────────────

    @staticmethod
    def _is_cloud_or_reparse(path: str) -> bool:
        try:
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            return bool(attrs & (_CLOUD_ONLY_MASK | _FILE_ATTR_REPARSE_POINT))
        except OSError:
            return True

    @classmethod
    def _quick_hash(cls, path: str, size: int) -> Optional[str]:
        if cls._is_cloud_or_reparse(path):
            return None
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

    def _full_hash(self, path: str, verified_local: bool = False) -> Optional[str]:
        if not verified_local and self._is_cloud_or_reparse(path):
            return None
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
                self.progress = 0.84 + (idx / max(1, total)) * 0.14

            # Dédupliquer les liens physiques NTFS (même st_dev + st_ino) pour éviter les faux doublons
            unique_inodes: List[Tuple[str, os.stat_result]] = []
            seen_inodes: Set[Tuple[int, int]] = set()
            for path, st in group:
                ino = getattr(st, "st_ino", 0)
                dev = getattr(st, "st_dev", 0)
                if ino:
                    key = (dev, ino)
                    if key in seen_inodes:
                        continue
                    seen_inodes.add(key)
                unique_inodes.append((path, st))
            if len(unique_inodes) < 2:
                continue

            by_qhash: Dict[str, List[Tuple[str, os.stat_result]]] = defaultdict(list)
            for path, st in unique_inodes:
                if self._cancel_event.is_set():
                    return
                qh = self._quick_hash(path, st.st_size)
                if qh:
                    by_qhash[qh].append((path, st))

            for qgroup in by_qhash.values():
                if len(qgroup) < 2:
                    continue
                by_full: Dict[str, List[Tuple[str, os.stat_result]]] = defaultdict(list)
                for path, st in qgroup:
                    self.current_file = path
                    fh = self._full_hash(path, verified_local=True)
                    if fh:
                        by_full[fh].append((path, st))

                for fgroup in by_full.values():
                    if len(fgroup) < 2:
                        continue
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

    # ── Agrégation ───────────────────────────────────────────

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
