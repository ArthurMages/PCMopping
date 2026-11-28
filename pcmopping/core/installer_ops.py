"""
PCMopping - Moteur d'installation et de désinstallation locale Windows (pur Python)
Extrait l'application compilée vers le dossier choisi par l'utilisateur, crée les raccourcis
Bureau / Menu Démarrer via [MS-SHLLINK] et enregistre la désinstallation dans Windows.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, List, Optional, Tuple

from pcmopping import __app_name__, __version__
from pcmopping.core.shortcuts import create_shortcut
from pcmopping.core.system_tools import _system_exe, is_admin

if os.name == "nt":
    import winreg
else:  # pragma: no cover - fallback hors Windows
    winreg = None  # type: ignore[assignment]

UNINSTALL_REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\PCMopping"
RUN_REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
APP_EXE_NAME = "PCMopping.exe"
INSTALL_META_NAME = "install_meta.json"


@dataclass(slots=True)
class InstallResult:
    """Résultat détaillé d'une installation locale de PCMopping."""

    install_dir: str
    exe_path: str
    files_extracted: int
    desktop_shortcut_path: Optional[str] = None
    start_menu_shortcut_path: Optional[str] = None
    registry_hive_name: str = ""
    warnings: List[str] = field(default_factory=list)


def default_install_dir() -> str:
    """Emplacement d'installation locale par défaut dans le profil utilisateur (sans UAC requis)."""
    local_app = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    return os.path.normpath(os.path.join(os.path.abspath(local_app), "Programs", __app_name__))


def _read_user_shell_folder(value_name: str, fallback: str) -> str:
    if os.name == "nt" and winreg is not None:
        try:
            sub = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ) as key:
                raw, _ = winreg.QueryValueEx(key, value_name)
                expanded = os.path.expandvars(str(raw or "").strip())
                if expanded:
                    return os.path.normpath(os.path.abspath(expanded))
        except OSError:
            pass
    return os.path.normpath(os.path.abspath(fallback))


def get_desktop_dir() -> str:
    """Retourne le dossier Bureau de l'utilisateur courant (prend en compte OneDrive/redirections)."""
    return _read_user_shell_folder("Desktop", os.path.join(os.path.expanduser("~"), "Desktop"))


def get_start_menu_programs_dir() -> str:
    """Retourne le dossier Programmes du Menu Démarrer de l'utilisateur courant."""
    appdata = os.environ.get("APPDATA") or os.path.expanduser("~")
    fallback = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs")
    return _read_user_shell_folder("Programs", fallback)


def _forbidden_install_paths() -> Tuple[set[str], List[str]]:
    """Construit l'ensemble des chemins système et dossiers utilisateurs protégés."""
    exact: set[str] = set()
    prefixes: List[str] = []

    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot")
    if windir:
        wnorm = os.path.normpath(os.path.abspath(windir)).casefold()
        exact.add(wnorm)
        prefixes.append(wnorm + os.sep)

    for env_key in (
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "PUBLIC",
    ):
        val = os.environ.get(env_key)
        if val:
            exact.add(os.path.normpath(os.path.abspath(val)).casefold())

    user_prof = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    for sub in ("Documents", "Downloads", "Desktop", "Pictures", "Videos", "Music"):
        exact.add(os.path.normpath(os.path.abspath(os.path.join(user_prof, sub))).casefold())
    exact.add(get_desktop_dir().casefold())
    exact.add(get_start_menu_programs_dir().casefold())
    exact.add(os.path.normpath(os.path.abspath(tempfile.gettempdir())).casefold())
    return exact, prefixes


def validate_install_dir(raw_path: str) -> Tuple[bool, str, str]:
    """Valide qu'un chemin cible d'installation est local, sûr et dédié à l'application."""
    txt = (raw_path or "").strip()
    if not txt or any(ord(c) < 32 for c in txt) or any(ch in txt for ch in ('"', "*", "?", "<", ">", "|")):
        return False, "", "Chemin d'installation invalide."

    expanded = os.path.expandvars(txt)
    if expanded.startswith("\\\\"):
        return False, "", "Veuillez choisir un dossier local sur ce PC (pas de partage réseau)."
    if not os.path.isabs(expanded):
        return False, "", "Veuillez indiquer un chemin absolu complet (ex: C:\\...\\PCMopping)."

    norm = os.path.normpath(os.path.abspath(expanded))
    _, tail = os.path.splitdrive(norm)
    if tail in ("", os.sep):
        return False, "", "Impossible d'installer directement à la racine d'un lecteur."

    low = norm.casefold()
    exact_forbidden, prefix_forbidden = _forbidden_install_paths()
    if low in exact_forbidden or any(low.startswith(p) for p in prefix_forbidden):
        return False, "", "Cet emplacement système ou personnel ne peut pas servir de dossier racine. Choisissez un sous-dossier PCMopping."

    if os.path.islink(norm):
        return False, "", "Le dossier cible ne doit pas être un lien symbolique."
    if os.path.isfile(norm):
        return False, "", "Un fichier porte déjà ce nom."

    if os.path.isdir(norm):
        try:
            entries = os.listdir(norm)
        except OSError as exc:
            return False, "", f"Impossible d'inspecter le dossier cible : {exc}"
        if entries:
            names_low = {e.casefold() for e in entries}
            base_low = os.path.basename(norm).casefold()
            if base_low != __app_name__.casefold() and APP_EXE_NAME.casefold() not in names_low:
                return (
                    False,
                    "",
                    "Ce dossier contient déjà d'autres fichiers. Choisissez un sous-dossier dédié (ex: ...\\PCMopping).",
                )

    return True, norm, ""


def can_write_install_dir(install_dir: str) -> Tuple[bool, str]:
    """Vérifie sans laisser de trace si le processus courant a les droits d'écriture dans `install_dir`."""
    probe_dir = os.path.abspath(install_dir)
    while probe_dir and not os.path.exists(probe_dir):
        parent = os.path.dirname(probe_dir)
        if parent == probe_dir:
            probe_dir = ""
            break
        probe_dir = parent

    if not probe_dir or not os.path.isdir(probe_dir):
        return False, "Lecteur ou dossier parent introuvable."

    probe_file = os.path.join(probe_dir, f".pcm_probe_{os.getpid()}_{secrets.token_hex(4)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(probe_file, flags, 0o600)
        os.close(fd)
        return True, ""
    except PermissionError:
        return False, "Droits administrateur requis pour écrire dans cet emplacement. Choisissez un dossier utilisateur ou relancez en administrateur."
    except OSError as exc:
        return False, f"Emplacement inaccessible en écriture : {exc}"
    finally:
        if os.path.exists(probe_file):
            try:
                os.remove(probe_file)
            except OSError:
                pass


def find_bundled_payload() -> Optional[str]:
    """Localise l'archive `payload.zip` embarquée dans l'installeur ou dans le dossier build local."""
    candidates: List[str] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "payload.zip"))
    if sys.executable:
        candidates.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "payload.zip"))
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    candidates.append(os.path.join(repo_root, "build", "payload.zip"))
    candidates.append(os.path.join(repo_root, "installer", "payload.zip"))
    for cand in candidates:
        if os.path.isfile(cand):
            return cand
    return None


def _is_safe_zip_member(member: zipfile.ZipInfo, dest_root_abs: str) -> Tuple[bool, str]:
    """Valide une entrée ZIP contre Zip-Slip et liens symboliques."""
    raw = member.filename.replace("\\", "/")
    if not raw or raw.startswith("/") or ":" in raw:
        return False, ""
    parts = [p for p in raw.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False, ""
    mode = (member.external_attr >> 16) & 0o170000
    if mode == stat.S_IFLNK:
        return False, ""
    dest_path = os.path.abspath(os.path.join(dest_root_abs, *parts))
    try:
        if os.path.commonpath([dest_root_abs, dest_path]) != dest_root_abs:
            return False, ""
    except ValueError:
        return False, ""
    return True, dest_path


def extract_payload_zip(
    zip_path: str,
    install_dir: str,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> int:
    """Extrait l'archive `payload.zip` vers `install_dir` en vérifiant chaque membre."""
    dest_root = os.path.abspath(os.path.normpath(install_dir))
    os.makedirs(dest_root, exist_ok=True)
    if os.path.islink(dest_root):
        raise ValueError("Le dossier de destination ne peut pas être un lien symbolique.")

    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        file_infos = [info for info in infos if not info.is_dir()]
        total = max(1, len(file_infos))
        extracted = 0

        for info in infos:
            safe, dest_path = _is_safe_zip_member(info, dest_root)
            if not safe:
                raise ValueError(f"Entrée d'archive non sécurisée refusée : {info.filename}")
            if info.is_dir():
                os.makedirs(dest_path, exist_ok=True)
                continue
            parent = os.path.dirname(dest_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            if os.path.islink(dest_path):
                raise ValueError(f"Cible lien symbolique refusée : {dest_path}")

            with zf.open(info, "r") as src, open(dest_path, "wb") as dst:
                shutil.copyfileobj(src, dst, length=65536)

            extracted += 1
            if progress_cb:
                progress_cb(extracted, total, info.filename)

    return extracted


def _dir_size_kb(root_dir: str) -> int:
    total = 0
    for r, _, files in os.walk(root_dir):
        for fn in files:
            try:
                total += os.path.getsize(os.path.join(r, fn))
            except OSError:
                pass
    return max(1, total // 1024)


def _select_uninstall_hive(install_dir: str) -> int:
    """Utilise HKLM si admin et installation dans Program Files, sinon HKCU (sans élévation requise)."""
    if os.name != "nt" or winreg is None:
        return 0
    norm_low = os.path.normpath(os.path.abspath(install_dir)).casefold()
    pf_roots = []
    for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        val = os.environ.get(env_key)
        if val:
            pf_roots.append(os.path.normpath(os.path.abspath(val)).casefold() + os.sep)
    if is_admin() and any(norm_low.startswith(p) for p in pf_roots):
        return winreg.HKEY_LOCAL_MACHINE
    return winreg.HKEY_CURRENT_USER


def _write_uninstall_registry(
    hive: int,
    install_dir: str,
    exe_path: str,
    size_kb: int,
    reg_subkey: str = UNINSTALL_REG_SUBKEY,
) -> None:
    if os.name != "nt" or winreg is None or not hive:
        return
    with winreg.CreateKeyEx(hive, reg_subkey, 0, winreg.KEY_WRITE) as key:
        winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, __app_name__)
        winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, __version__)
        winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, __app_name__)
        winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, install_dir)
        winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, f"{exe_path},0")
        winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, f'"{exe_path}" --uninstall')
        winreg.SetValueEx(key, "QuietUninstallString", 0, winreg.REG_SZ, f'"{exe_path}" --uninstall --silent')
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "EstimatedSize", 0, winreg.REG_DWORD, int(size_kb))


def install_pcmopping(
    install_dir: str,
    payload_zip: str,
    *,
    create_desktop_shortcut: bool = True,
    create_start_menu_shortcut: bool = True,
    desktop_dir: Optional[str] = None,
    start_menu_dir: Optional[str] = None,
    register_windows_uninstall: bool = True,
    uninstall_reg_subkey: str = UNINSTALL_REG_SUBKEY,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> InstallResult:
    """Installe PCMopping localement depuis `payload_zip` vers `install_dir`."""
    ok, norm_dir, err = validate_install_dir(install_dir)
    if not ok:
        raise ValueError(err)

    writable, werr = can_write_install_dir(norm_dir)
    if not writable:
        raise PermissionError(werr)

    if not os.path.isfile(payload_zip):
        raise FileNotFoundError(f"Archive d'installation introuvable : {payload_zip}")

    try:
        count = extract_payload_zip(payload_zip, norm_dir, progress_cb=progress_cb)
    except PermissionError as exc:
        raise PermissionError(
            "Impossible de remplacer un fichier en cours d'utilisation. Fermez PCMopping puis réessayez."
        ) from exc

    exe_path = os.path.join(norm_dir, APP_EXE_NAME)
    if not os.path.isfile(exe_path):
        raise FileNotFoundError(
            f"L'archive ne contient pas {APP_EXE_NAME} dans {norm_dir}."
        )

    warnings: List[str] = []
    desktop_lnk: Optional[str] = None
    start_lnk: Optional[str] = None

    if create_desktop_shortcut:
        try:
            d_dir = desktop_dir or get_desktop_dir()
            desktop_lnk = os.path.join(d_dir, f"{__app_name__}.lnk")
            create_shortcut(
                desktop_lnk,
                exe_path,
                working_dir=norm_dir,
                description="PCMopping - Maintenance et nettoyage Windows",
                icon_location=exe_path,
                icon_index=0,
            )
        except OSError as exc:
            desktop_lnk = None
            warnings.append(f"Raccourci Bureau non créé : {exc}")

    if create_start_menu_shortcut:
        try:
            sm_root = start_menu_dir or get_start_menu_programs_dir()
            sm_app_dir = os.path.join(sm_root, __app_name__)
            start_lnk = os.path.join(sm_app_dir, f"{__app_name__}.lnk")
            create_shortcut(
                start_lnk,
                exe_path,
                working_dir=norm_dir,
                description="PCMopping - Maintenance et nettoyage Windows",
                icon_location=exe_path,
                icon_index=0,
            )
            uninst_lnk = os.path.join(sm_app_dir, f"Désinstaller {__app_name__}.lnk")
            create_shortcut(
                uninst_lnk,
                exe_path,
                arguments="--uninstall",
                working_dir=norm_dir,
                description=f"Désinstaller {__app_name__}",
                icon_location=exe_path,
                icon_index=0,
            )
        except OSError as exc:
            start_lnk = None
            warnings.append(f"Raccourci Menu Démarrer non créé : {exc}")

    hive = _select_uninstall_hive(norm_dir)
    hive_name = ""
    if register_windows_uninstall and os.name == "nt" and winreg is not None and hive:
        hive_name = "HKLM" if hive == winreg.HKEY_LOCAL_MACHINE else "HKCU"
        try:
            _write_uninstall_registry(
                hive,
                norm_dir,
                exe_path,
                _dir_size_kb(norm_dir),
                reg_subkey=uninstall_reg_subkey,
            )
        except OSError as exc:
            warnings.append(f"Entrée Programmes Windows non enregistrée : {exc}")

    meta = {
        "app_name": __app_name__,
        "version": __version__,
        "install_dir": norm_dir,
        "exe_path": exe_path,
        "desktop_shortcut": desktop_lnk,
        "start_menu_shortcut": start_lnk,
        "registry_hive": hive_name,
        "installed_at": datetime.now(timezone.utc).isoformat(),
    }
    meta_path = os.path.join(norm_dir, INSTALL_META_NAME)
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".meta-", suffix=".tmp", dir=norm_dir)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as mf:
            json.dump(meta, mf, indent=2, ensure_ascii=False)
            mf.flush()
            os.fsync(mf.fileno())
        os.replace(tmp_path, meta_path)
    except OSError as exc:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
        warnings.append(f"Métadonnées locales non écrites : {exc}")

    return InstallResult(
        install_dir=norm_dir,
        exe_path=exe_path,
        files_extracted=count,
        desktop_shortcut_path=desktop_lnk,
        start_menu_shortcut_path=start_lnk,
        registry_hive_name=hive_name,
        warnings=warnings,
    )


def _is_safe_uninstall_dir(install_dir: str) -> Tuple[bool, str]:
    """Vérifie strictement qu'un dossier ciblé pour désinstallation appartient bien à PCMopping."""
    txt = (install_dir or "").strip()
    if not txt or '"' in txt or any(ord(c) < 32 for c in txt):
        return False, ""
    norm = os.path.normpath(os.path.abspath(txt))
    _, tail = os.path.splitdrive(norm)
    if tail in ("", os.sep):
        return False, ""
    exact_forbidden, prefix_forbidden = _forbidden_install_paths()
    low = norm.casefold()
    if low in exact_forbidden or any(low.startswith(p) for p in prefix_forbidden):
        return False, ""
    if os.path.islink(norm) or not os.path.isdir(norm):
        return False, ""
    base_match = os.path.basename(norm).casefold() == __app_name__.casefold()
    has_marker = os.path.isfile(os.path.join(norm, APP_EXE_NAME)) or os.path.isfile(
        os.path.join(norm, INSTALL_META_NAME)
    )
    if not (base_match or has_marker):
        return False, ""
    return True, norm


def _delete_reg_key_if_present(hive: int, subkey: str) -> None:
    if os.name != "nt" or winreg is None:
        return
    for flag in (0, winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
        try:
            winreg.DeleteKeyEx(hive, subkey, flag, 0)
        except OSError:
            pass


def uninstall_pcmopping(
    install_dir: str,
    *,
    remove_user_data: bool = False,
    schedule_self_delete: bool = True,
    desktop_dir: Optional[str] = None,
    start_menu_dir: Optional[str] = None,
    uninstall_reg_subkey: str = UNINSTALL_REG_SUBKEY,
    user_data_dirs: Optional[List[str]] = None,
) -> Tuple[bool, str]:
    """Désinstalle PCMopping (raccourcis, entrée Programmes Windows et dossier d'installation)."""
    safe, norm_dir = _is_safe_uninstall_dir(install_dir)
    if not safe:
        return False, "Dossier d'installation PCMopping introuvable ou protégé."

    meta_desktop = None
    meta_start = None
    meta_path = os.path.join(norm_dir, INSTALL_META_NAME)
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            if isinstance(meta, dict):
                meta_desktop = meta.get("desktop_shortcut")
                meta_start = meta.get("start_menu_shortcut")
        except (OSError, ValueError):
            pass

    d_dir = desktop_dir or get_desktop_dir()
    for lnk in {meta_desktop, os.path.join(d_dir, f"{__app_name__}.lnk")}:
        if lnk and os.path.isfile(lnk) and not os.path.islink(lnk):
            try:
                os.remove(lnk)
            except OSError:
                pass

    sm_root = start_menu_dir or get_start_menu_programs_dir()
    sm_app_dir = os.path.join(sm_root, __app_name__)
    for lnk in {
        meta_start,
        os.path.join(sm_app_dir, f"{__app_name__}.lnk"),
        os.path.join(sm_app_dir, f"Désinstaller {__app_name__}.lnk"),
    }:
        if lnk and os.path.isfile(lnk) and not os.path.islink(lnk):
            try:
                os.remove(lnk)
            except OSError:
                pass
    if os.path.isdir(sm_app_dir) and not os.path.islink(sm_app_dir):
        try:
            if not os.listdir(sm_app_dir):
                os.rmdir(sm_app_dir)
        except OSError:
            pass

    if os.name == "nt" and winreg is not None:
        for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            _delete_reg_key_if_present(hive, uninstall_reg_subkey)

    if remove_user_data:
        targets = user_data_dirs
        if targets is None:
            targets = []
            for env_key in ("APPDATA", "LOCALAPPDATA"):
                base = os.environ.get(env_key)
                if base:
                    targets.append(os.path.join(base, __app_name__))
        for d in targets:
            if d and os.path.isdir(d) and not os.path.islink(d):
                shutil.rmtree(d, ignore_errors=True)

    running_exe = os.path.normpath(os.path.abspath(sys.executable)).casefold() if getattr(sys, "frozen", False) else ""
    inside_target = bool(running_exe and running_exe.startswith(norm_dir.casefold() + os.sep))

    if schedule_self_delete and os.name == "nt" and inside_target:
        cmd_exe = _system_exe("cmd.exe")
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        # Re-valide absence de guillemets avant d'invoquer cmd /c pour suppression différée après sortie.
        cmd_args = f'/c ping 127.0.0.1 -n 3 > nul & rmdir /s /q "{norm_dir}"'
        subprocess.Popen(
            f'"{cmd_exe}" {cmd_args}',
            executable=cmd_exe,
            shell=False,
            creationflags=creation_flags,
        )
        return True, f"PCMopping sera complètement supprimé de {norm_dir} dans quelques instants."

    try:
        shutil.rmtree(norm_dir)
    except OSError as exc:
        return False, f"Raccourcis retirés, mais certains fichiers n'ont pas pu être supprimés : {exc}"
    return True, f"PCMopping a été désinstallé de {norm_dir}."
