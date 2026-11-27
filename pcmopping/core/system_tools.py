"""
PCMopping - Outils Système Pro (concurrent direct de CCleaner Tools +)
  - Spécifications matérielles & système complètes (get_system_specs)
  - Gestionnaire de démarrage Windows (Registre Run + StartupApproved + dossiers Startup)
  - Gestionnaire de désinstallation de programmes (64-bit / 32-bit / Utilisateur)
  - Inspecteur d'extensions de navigateurs (Chrome, Edge, Brave, Opera, Vivaldi, Firefox)
  - Gestionnaire de tâches planifiées Windows (get_scheduled_tasks_list)
  - Effacement sécurisé de fichiers & d'espace libre (shred_file, shred_path, wipe_free_space)
  - Moniteur de processus CPU/RAM + Flush DNS + élévation UAC + Tâche planifiée auto-clean
"""

import ctypes
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import winreg
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

from pcmopping.core.audit import AuditLogError, AuditRecordAfterOperationError, audited_operation
from pcmopping.core.enterprise_policy import PolicyConfigurationError, load_managed_policy
from pcmopping.core.registry_cleaner import _delete_key_tree, _exists_with_wow64, _extract_local_target

_CRITICAL_PROCESS_NAMES = {
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "memory compression",
    "explorer.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "conhost.exe",
    "dllhost.exe",
    "dashost.exe",
    "wudfhost.exe",
}

_PROC_CACHE: Dict[int, Any] = {}
_PROC_CACHE_LOCK = threading.Lock()


# ═══════════════════════════════════════════════════════════════
#  UTILITAIRES SOUS-PROCESSUS & ÉLÉVATION ADMIN, DNS, TÂCHE
# ═══════════════════════════════════════════════════════════════


def _system_exe(exe_name: str, *, in_windir: bool = False) -> str:
    """Résout un binaire système Windows natif via %WINDIR% pour éviter tout détournement de PATH."""
    if os.name != "nt":
        return exe_name
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows"
    candidate = os.path.join(windir, exe_name) if in_windir else os.path.join(windir, "System32", exe_name)
    return candidate if os.path.isfile(candidate) else exe_name


def _run_cmd(args: List[str], timeout: int = 10) -> Tuple[int, str, str]:
    """Exécute un outil CLI Windows sans erreur d'encodage OEM (fr/en)."""
    enc = "oem" if os.name == "nt" else "utf-8"
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding=enc,
        errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        timeout=timeout,
    )
    return proc.returncode, (proc.stdout or "").strip(), (proc.stderr or "").strip()


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def open_in_explorer(path: str) -> None:
    """Ouvre l'Explorateur Windows sur l'élément ou son dossier parent."""
    norm = os.path.normpath(path)
    explorer = _system_exe("explorer.exe", in_windir=True)
    if os.path.exists(norm):
        subprocess.Popen([explorer, "/select,", norm])
    else:
        parent = os.path.dirname(norm)
        if os.path.isdir(parent):
            subprocess.Popen([explorer, parent])


def _resolve_root_entrypoint() -> Optional[str]:
    """Retourne le chemin vers main.py à la racine du dépôt s'il existe."""
    root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    candidate = os.path.join(root_dir, "main.py")
    return candidate if os.path.isfile(candidate) else None


def relaunch_as_admin() -> bool:
    """Relance PCMopping avec élévation UAC."""
    if os.name != "nt":
        return False
    try:
        if getattr(sys, "frozen", False):
            exe = sys.executable
            params = " ".join(f'"{a}"' for a in sys.argv[1:])
        else:
            exe = sys.executable
            script = _resolve_root_entrypoint() or os.path.abspath(sys.argv[0])
            params = f'"{script}" ' + " ".join(f'"{a}"' for a in sys.argv[1:])
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params.strip(), None, 1)
        return ret > 32
    except Exception:
        return False


def flush_dns_cache() -> Tuple[bool, str]:
    """Vide le cache DNS Windows via ipconfig /flushdns."""
    try:
        rc, out, err = _run_cmd([_system_exe("ipconfig.exe"), "/flushdns"], timeout=10)
        msg = out or err or "Cache DNS vidé."
        return rc == 0, msg
    except Exception as exc:
        return False, str(exc)


def _is_safe_task_identifier(name: str) -> bool:
    if not name or len(name) > 260:
        return False
    if any(ord(c) < 32 for c in name) or '"' in name:
        return False
    return ".." not in name.replace("/", "\\").split("\\")


def get_scheduled_task_status(task_name: str = "PCMopping_AutoClean") -> bool:
    if os.name != "nt" or not _is_safe_task_identifier(task_name):
        return False
    try:
        rc, _, _ = _run_cmd([_system_exe("schtasks.exe"), "/Query", "/TN", task_name], timeout=8)
        return rc == 0
    except Exception:
        return False


def create_scheduled_task(task_name: str = "PCMopping_AutoClean", schedule: str = "WEEKLY") -> Tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows uniquement"
    if not _is_safe_task_identifier(task_name):
        return False, "Nom de tâche planifiée invalide."
    sched_norm = (schedule or "").upper().strip()
    if sched_norm not in {"DAILY", "WEEKLY", "MONTHLY"}:
        return False, "Fréquence planifiée invalide."
    if getattr(sys, "frozen", False):
        cmd = f'"{sys.executable}" --auto-clean'
    else:
        main_py = _resolve_root_entrypoint() or os.path.abspath(sys.argv[0])
        cmd = f'"{sys.executable}" "{main_py}" --auto-clean'
    try:
        rc, out, err = _run_cmd(
            [_system_exe("schtasks.exe"), "/Create", "/F", "/SC", sched_norm, "/ST", "10:00", "/TN", task_name, "/TR", cmd],
            timeout=10,
        )
        return rc == 0, (out or err)
    except Exception as exc:
        return False, str(exc)


def delete_scheduled_task(task_name: str = "PCMopping_AutoClean") -> Tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows uniquement"
    if not _is_safe_task_identifier(task_name):
        return False, "Nom de tâche planifiée invalide."
    try:
        rc, out, err = _run_cmd([_system_exe("schtasks.exe"), "/Delete", "/F", "/TN", task_name], timeout=10)
        return rc == 0, (out or err)
    except Exception as exc:
        return False, str(exc)


# ═══════════════════════════════════════════════════════════════
#  SPÉCIFICATIONS MATÉRIELLES & SYSTÈME (EN-TÊTE FAÇON CCLEANER)
# ═══════════════════════════════════════════════════════════════


def _read_reg_str(hive: int, subkey: str, val_name: str, wow64: int = 0) -> str:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | wow64) as k:
            val, _ = winreg.QueryValueEx(k, val_name)
            return re.sub(r"\s+", " ", str(val or "").replace("\xa0", " ")).strip()
    except OSError:
        return ""


def _read_reg_int(hive: int, subkey: str, val_name: str, wow64: int = 0) -> int:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | wow64) as k:
            val, _ = winreg.QueryValueEx(k, val_name)
            return int(val)
    except (OSError, ValueError, TypeError):
        return 0


def _format_uptime(seconds: int) -> str:
    seconds = max(0, int(seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    parts: List[str] = []
    if days:
        parts.append(f"{days} j")
    if hours or days:
        parts.append(f"{hours} h")
    parts.append(f"{minutes} min")
    return " ".join(parts)


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def get_system_specs() -> Dict[str, Any]:
    """Retourne les informations détaillées du poste (OS, CPU, RAM, carte mère, uptime, admin)."""
    os_name = f"{platform.system()} {platform.release()}".strip()
    os_version = platform.version()
    os_build = platform.version()
    cpu_model = platform.processor() or "Processeur inconnu"
    cpu_mhz = 0
    motherboard = ""
    system_model = ""
    gpu_name = ""
    ram_total = 0
    ram_avail = 0
    ram_used = 0
    ram_pct = 0.0
    uptime_sec = 0

    if os.name == "nt":
        w64 = winreg.KEY_WOW64_64KEY
        nt_ver = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        prod = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, nt_ver, "ProductName", w64)
        disp_ver = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, nt_ver, "DisplayVersion", w64)
        build_str = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, nt_ver, "CurrentBuildNumber", w64) or _read_reg_str(
            winreg.HKEY_LOCAL_MACHINE, nt_ver, "CurrentBuild", w64
        )
        ubr = _read_reg_int(winreg.HKEY_LOCAL_MACHINE, nt_ver, "UBR", w64)

        try:
            build_num = int(build_str)
        except ValueError:
            build_num = 0
        if prod:
            if build_num >= 22000 and prod.startswith("Windows 10"):
                prod = prod.replace("Windows 10", "Windows 11", 1)
            os_name = f"{prod} {disp_ver}".strip() if disp_ver else prod
        if disp_ver:
            os_version = disp_ver
        if build_str:
            os_build = f"{build_str}.{ubr}" if ubr else build_str

        cpu_key = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
        reg_cpu = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, cpu_key, "ProcessorNameString", w64)
        if reg_cpu:
            cpu_model = reg_cpu
        cpu_mhz = _read_reg_int(winreg.HKEY_LOCAL_MACHINE, cpu_key, "~MHz", w64)

        bios_key = r"HARDWARE\DESCRIPTION\System\BIOS"
        bb_mfg = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, bios_key, "BaseBoardManufacturer", w64)
        bb_prod = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, bios_key, "BaseBoardProduct", w64)
        sys_mfg = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, bios_key, "SystemManufacturer", w64)
        sys_prod = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, bios_key, "SystemProductName", w64)
        motherboard = " ".join(x for x in (bb_mfg, bb_prod) if x).strip()
        system_model = " ".join(x for x in (sys_mfg, sys_prod) if x).strip()
        if not motherboard:
            motherboard = system_model

        # Carte graphique via classe d'affichage Windows
        try:
            disp_cls = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, disp_cls, 0, winreg.KEY_READ | w64) as k:
                candidates: List[str] = []
                for i in range(winreg.QueryInfoKey(k)[0]):
                    sub = winreg.EnumKey(k, i)
                    if sub.isdigit():
                        desc = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, f"{disp_cls}\\{sub}", "DriverDesc", w64)
                        if desc:
                            candidates.append(desc)
                real_gpus = [g for g in candidates if "virtual" not in g.lower() and "basic" not in g.lower()]
                gpu_name = (real_gpus or candidates or [""])[0]
        except OSError:
            pass

        try:
            mem = _MEMORYSTATUSEX()
            mem.dwLength = ctypes.sizeof(mem)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(mem)):
                ram_total = int(mem.ullTotalPhys)
                ram_avail = int(mem.ullAvailPhys)
                ram_used = max(0, ram_total - ram_avail)
                ram_pct = round((ram_used / ram_total) * 100.0, 1) if ram_total else float(mem.dwMemoryLoad)
        except Exception:
            pass

        try:
            uptime_sec = int(ctypes.windll.kernel32.GetTickCount64() // 1000)
        except Exception:
            pass

    cores_phys = 0
    cores_log = os.cpu_count() or 0
    try:
        import psutil

        cores_phys = psutil.cpu_count(logical=False) or 0
        cores_log = psutil.cpu_count(logical=True) or cores_log
        if ram_total == 0:
            vm = psutil.virtual_memory()
            ram_total = int(vm.total)
            ram_avail = int(vm.available)
            ram_used = int(vm.used)
            ram_pct = float(vm.percent)
        if uptime_sec == 0:
            uptime_sec = max(0, int(time.time() - psutil.boot_time()))
    except Exception:
        pass

    arch = platform.machine() or ("AMD64" if sys.maxsize > 2**32 else "x86")
    bits = "64-bit" if sys.maxsize > 2**32 else "32-bit"

    return {
        "os_name": os_name,
        "os_version": os_version,
        "os_build": os_build,
        "architecture": f"{bits} ({arch})",
        "machine_name": platform.node() or os.environ.get("COMPUTERNAME", ""),
        "user_name": os.environ.get("USERNAME", ""),
        "cpu_model": cpu_model,
        "cpu_cores_physical": cores_phys,
        "cpu_cores_logical": cores_log,
        "cpu_mhz": cpu_mhz,
        "gpu_name": gpu_name,
        "motherboard": motherboard or "—",
        "system_model": system_model or "—",
        "ram_total_bytes": ram_total,
        "ram_used_bytes": ram_used,
        "ram_available_bytes": ram_avail,
        "ram_percent": ram_pct,
        "ram_total_gb": round(ram_total / (1024**3), 1) if ram_total else 0.0,
        "uptime_seconds": uptime_sec,
        "uptime_str": _format_uptime(uptime_sec),
        "python_version": platform.python_version(),
        "is_admin": is_admin(),
    }


# ═══════════════════════════════════════════════════════════════
#  GESTIONNAIRE DE DÉMARRAGE
# ═══════════════════════════════════════════════════════════════


@dataclass(slots=True)
class StartupItem:
    name: str
    command: str
    exe_path: Optional[str]
    location_label: str
    source_type: str  # "registry" | "folder"
    hive: Optional[int] = None
    subkey: str = ""
    wow64_flag: int = 0
    approved_subkey: str = ""
    file_path: str = ""
    enabled: bool = True
    exists_on_disk: bool = True


def _extract_exe_path(cmd: str) -> Optional[str]:
    return _extract_local_target(cmd, is_path_only=False)


def _read_startup_approved(hive: int, approved_subkey: str, item_name: str, wow64: int) -> bool:
    hives = [hive]
    if hive == winreg.HKEY_LOCAL_MACHINE:
        hives.append(winreg.HKEY_CURRENT_USER)
    for h in hives:
        flag = wow64 if h == hive else 0
        try:
            with winreg.OpenKey(h, approved_subkey, 0, winreg.KEY_READ | flag) as key:
                data, _ = winreg.QueryValueEx(key, item_name)
                if isinstance(data, bytes) and len(data) >= 1:
                    # 0x02 / 0x06 = Enabled, 0x03 / 0x07 = Disabled (bit 0 == 1)
                    return (data[0] & 0x01) == 0
        except OSError:
            continue
    return True


def get_startup_items() -> List[StartupItem]:
    items: List[StartupItem] = []
    if os.name != "nt":
        return items

    reg_sources = [
        (
            "Registre Utilisateur (HKCU)",
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            0,
        ),
        (
            "Registre Machine 64-bit (HKLM)",
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            winreg.KEY_WOW64_64KEY,
        ),
        (
            "Registre Machine 32-bit (WOW64)",
            winreg.HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            winreg.KEY_WOW64_32KEY,
        ),
    ]

    for lbl, hive, subkey, app_subkey, wflag in reg_sources:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | wflag) as key:
                _, val_cnt, _ = winreg.QueryInfoKey(key)
                for i in range(val_cnt):
                    try:
                        vname, vdata, _ = winreg.EnumValue(key, i)
                        cmd = str(vdata)
                        exe_p = _extract_exe_path(cmd)
                        exists = _exists_with_wow64(exe_p, wflag) if exe_p else True
                        enabled = _read_startup_approved(hive, app_subkey, vname, wflag)
                        items.append(
                            StartupItem(
                                name=vname,
                                command=cmd,
                                exe_path=exe_p,
                                location_label=lbl,
                                source_type="registry",
                                hive=hive,
                                subkey=subkey,
                                wow64_flag=wflag,
                                approved_subkey=app_subkey,
                                enabled=enabled,
                                exists_on_disk=exists,
                            )
                        )
                    except OSError:
                        continue
        except OSError:
            continue

    # Dossiers Démarrage Windows
    appdata = os.environ.get("APPDATA", "")
    sys_drive = os.environ.get("SystemDrive", "C:")
    progdata = os.environ.get("PROGRAMDATA", os.path.join(sys_drive + "\\", "ProgramData"))
    folder_sources = [
        (
            "Dossier Démarrage Utilisateur",
            winreg.HKEY_CURRENT_USER,
            os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
        (
            "Dossier Démarrage Commun",
            winreg.HKEY_LOCAL_MACHINE,
            os.path.join(progdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
        ),
    ]
    try:
        from pcmopping.core.lnk_parser import is_broken_shortcut
    except ImportError:
        is_broken_shortcut = None

    for lbl, hive, fdir, app_sub in folder_sources:
        if not os.path.isdir(fdir):
            continue
        try:
            for entry in os.scandir(fdir):
                if entry.name.lower() == "desktop.ini" or not entry.is_file(follow_symlinks=False):
                    continue
                enabled = _read_startup_approved(hive, app_sub, entry.name, 0)
                exists = True
                if entry.name.lower().endswith(".lnk") and is_broken_shortcut is not None:
                    try:
                        broken, _ = is_broken_shortcut(entry.path)
                        if broken:
                            exists = False
                    except Exception:
                        pass
                items.append(
                    StartupItem(
                        name=entry.name,
                        command=entry.path,
                        exe_path=entry.path,
                        location_label=lbl,
                        source_type="folder",
                        hive=hive,
                        approved_subkey=app_sub,
                        file_path=entry.path,
                        enabled=enabled,
                        exists_on_disk=exists,
                    )
                )
        except OSError:
            pass

    items.sort(key=lambda x: (not x.enabled, x.name.lower()))
    return items


def toggle_startup_item(item: StartupItem, enable: bool) -> Tuple[bool, str]:
    if os.name != "nt" or not item.hive or not item.approved_subkey:
        return False, "Non supporté"
    val_bytes = (b"\x02" if enable else b"\x03") + b"\x00" * 11
    try:
        with winreg.CreateKeyEx(item.hive, item.approved_subkey, 0, winreg.KEY_SET_VALUE | item.wow64_flag) as key:
            winreg.SetValueEx(key, item.name, 0, winreg.REG_BINARY, val_bytes)
        item.enabled = enable
        return True, "Activé" if enable else "Désactivé"
    except PermissionError:
        return False, "Droits administrateur requis pour modifier HKLM."
    except OSError as exc:
        return False, str(exc)


def delete_startup_item(item: StartupItem) -> Tuple[bool, str]:
    try:
        policy = load_managed_policy()
        if item.source_type == "registry" and item.hive:
            if policy.disable_registry_cleaning:
                raise PolicyConfigurationError("La modification des entrées du Registre est désactivée sur ce poste.")

            def remove_registry_value() -> None:
                with winreg.OpenKey(item.hive, item.subkey, 0, winreg.KEY_SET_VALUE | item.wow64_flag) as key:
                    winreg.DeleteValue(key, item.name)

            audited_operation(
                "startup_registry_delete",
                f"Registry\\{item.subkey}\\{item.name}",
                remove_registry_value,
            )
            return True, "Entrée supprimée du registre."
        if item.source_type == "folder" and item.file_path and os.path.exists(item.file_path):
            policy.check_deletion_mode("permanent")
            audited_operation(
                "startup_file_delete",
                item.file_path,
                lambda: os.remove(item.file_path),
            )
            return True, "Fichier de démarrage supprimé."
    except AuditRecordAfterOperationError as exc:
        return False, f"Action effectuée, mais journal incomplet : {exc}"
    except (AuditLogError, PolicyConfigurationError) as exc:
        return False, str(exc)
    except PermissionError:
        return False, "Droits administrateur requis."
    except OSError as exc:
        return False, str(exc)
    return False, "Élément introuvable."


# ═══════════════════════════════════════════════════════════════
#  DÉSINSTALLATEUR DE PROGRAMMES
# ═══════════════════════════════════════════════════════════════


@dataclass(slots=True)
class InstalledProgram:
    name: str
    version: str
    publisher: str
    install_date: str
    size_kb: int
    uninstall_cmd: str
    install_location: str
    hive: int
    subkey: str
    wow64_flag: int
    is_orphaned: bool = False


def _parse_size_kb(raw: Any) -> int:
    if raw is None or raw == "":
        return 0
    if isinstance(raw, (int, float)):
        return max(0, int(raw))
    txt = str(raw).strip()
    if not txt:
        return 0
    # Format avec unité texte éventuelle
    m_unit = re.match(r"^([\d\s.,]+)\s*(kb|ko|mb|mo|gb|go|b|o)?$", txt, re.IGNORECASE)
    if m_unit:
        num_str = m_unit.group(1).replace(" ", "").replace("\xa0", "")
        if "," in num_str and "." not in num_str:
            parts = num_str.split(",")
            num_str = "".join(parts) if len(parts[-1]) == 3 else num_str.replace(",", ".")
        else:
            num_str = num_str.replace(",", "")
        try:
            val = float(num_str)
            unit = (m_unit.group(2) or "kb").lower()
            if unit in ("gb", "go"):
                return max(0, int(val * 1024 * 1024))
            if unit in ("mb", "mo"):
                return max(0, int(val * 1024))
            if unit in ("b", "o"):
                return max(0, int(val / 1024))
            return max(0, int(val))
        except ValueError:
            pass
    try:
        return max(0, int(txt, 0))
    except ValueError:
        return 0


def _parse_install_date(raw: Any, key_filetime: int = 0) -> str:
    txt = str(raw or "").strip()
    if txt:
        if len(txt) == 8 and txt.isdigit():
            y, m, d = int(txt[0:4]), int(txt[4:6]), int(txt[6:8])
            if 1990 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31:
                return f"{d:02d}/{m:02d}/{y:04d}"
        m_iso = re.match(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$", txt)
        if m_iso:
            y, m, d = int(m_iso.group(1)), int(m_iso.group(2)), int(m_iso.group(3))
            if 1990 <= y <= 2100 and 1 <= m <= 12 and 1 <= d <= 31:
                return f"{d:02d}/{m:02d}/{y:04d}"
        m_slash = re.match(r"^(\d{1,2})[-/](\d{1,2})[-/](\d{4})$", txt)
        if m_slash:
            a, b, y = int(m_slash.group(1)), int(m_slash.group(2)), int(m_slash.group(3))
            if 1990 <= y <= 2100:
                if b > 12 and 1 <= a <= 12:
                    return f"{b:02d}/{a:02d}/{y:04d}"  # MM/DD/YYYY -> DD/MM/YYYY
                if 1 <= a <= 31 and 1 <= b <= 12:
                    return f"{a:02d}/{b:02d}/{y:04d}"
        if txt.isdigit() and 946684800 <= int(txt) <= 4102444800:
            return datetime.fromtimestamp(int(txt)).strftime("%d/%m/%Y")

    # Fallback fiable : date de dernière écriture de la clé Registre (FILETIME Windows)
    if key_filetime > 125911584000000000:  # >= 2000-01-01
        try:
            ts = (key_filetime - 116444736000000000) / 10_000_000
            return datetime.fromtimestamp(ts).strftime("%d/%m/%Y")
        except (OSError, OverflowError, ValueError):
            pass
    return ""


def get_installed_programs() -> List[InstalledProgram]:
    programs: List[InstalledProgram] = []
    seen: set = set()
    if os.name != "nt":
        return programs

    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_64KEY),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ | winreg.KEY_WOW64_32KEY),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_READ),
    ]
    for hive, subkey, access in roots:
        wflag = access & (winreg.KEY_WOW64_64KEY | winreg.KEY_WOW64_32KEY)
        try:
            with winreg.OpenKey(hive, subkey, 0, access) as key:
                cnt = winreg.QueryInfoKey(key)[0]
                for i in range(cnt):
                    try:
                        sk_name = winreg.EnumKey(key, i)
                        full_sub = f"{subkey}\\{sk_name}"
                        with winreg.OpenKey(hive, full_sub, 0, access) as sk:
                            try:
                                sys_comp, _ = winreg.QueryValueEx(sk, "SystemComponent")
                                if sys_comp == 1:
                                    continue
                            except OSError:
                                pass
                            try:
                                disp, _ = winreg.QueryValueEx(sk, "DisplayName")
                            except OSError:
                                continue
                            name = re.sub(r"\s+", " ", str(disp).replace("\xa0", " ")).strip()
                            if not name:
                                continue

                            def _q(val_name: str, default: Any = "") -> Any:
                                try:
                                    v, _ = winreg.QueryValueEx(sk, val_name)
                                    return v
                                except OSError:
                                    return default

                            _, _, key_ft = winreg.QueryInfoKey(sk)

                            ver = str(_q("DisplayVersion", "")).strip()
                            if not ver:
                                ver = str(_q("Version", "") or _q("Inno Setup CodeFile: Version", "")).strip()
                            if not ver:
                                maj = _q("MajorVersion", None)
                                minv = _q("MinorVersion", None)
                                if maj is None:
                                    maj = _q("VersionMajor", None)
                                    minv = _q("VersionMinor", None)
                                if maj is not None and minv is not None:
                                    ver = f"{maj}.{minv}"

                            pub_raw = str(_q("Publisher", "")).replace("\xa0", " ")
                            pub = re.sub(r"\s+", " ", pub_raw).strip()
                            dt = _parse_install_date(_q("InstallDate", ""), key_ft)
                            sz_kb = _parse_size_kb(_q("EstimatedSize", 0))
                            uninst = str(_q("UninstallString", "")).strip()
                            if not uninst:
                                uninst = str(_q("QuietUninstallString", "")).strip()
                            loc = str(_q("InstallLocation", "")).strip()

                            dedup_key = (name.lower(), ver.lower())
                            if dedup_key in seen:
                                continue
                            seen.add(dedup_key)

                            exe_t = _extract_exe_path(uninst)
                            loc_t = _extract_local_target(loc, is_path_only=True) if loc else None
                            has_loc = bool(loc_t and _exists_with_wow64(loc_t, wflag))
                            orphaned = False
                            if exe_t and "\\windows\\" not in exe_t.lower():
                                if not _exists_with_wow64(exe_t, wflag) and not has_loc:
                                    orphaned = True
                            elif not exe_t and not uninst and loc_t and not has_loc:
                                orphaned = True

                            programs.append(
                                InstalledProgram(
                                    name=name,
                                    version=ver or "—",
                                    publisher=pub or "—",
                                    install_date=dt or "—",
                                    size_kb=sz_kb,
                                    uninstall_cmd=uninst,
                                    install_location=loc,
                                    hive=hive,
                                    subkey=full_sub,
                                    wow64_flag=wflag,
                                    is_orphaned=orphaned,
                                )
                            )
                    except OSError:
                        continue
        except OSError:
            continue

    programs.sort(key=lambda p: p.name.lower())
    return programs


_UNINSTALL_SYS_BINS = {
    "msiexec": "msiexec.exe",
    "msiexec.exe": "msiexec.exe",
    "rundll32": "rundll32.exe",
    "rundll32.exe": "rundll32.exe",
    "regsvr32": "regsvr32.exe",
    "regsvr32.exe": "regsvr32.exe",
}
_QUOTED_UNINST_RE = re.compile(r'^\s*"([^"\r\n]+)"\s*(.*)$')
_UNQUOTED_UNINST_RE = re.compile(
    r'^\s*([A-Za-z]:\\[^\r\n]+?\.(?:exe|com|bat|cmd))(?=$|\s)\s*(.*)$',
    re.IGNORECASE,
)


def parse_uninstall_command(raw_cmd: str, wow64_flag: int = 0) -> Tuple[Optional[str], str]:
    """Résout de façon sûre l'exécutable et la ligne de commande d'un désinstalleur Windows (anti-CWE-428)."""
    cmd = os.path.expandvars((raw_cmd or "").strip())
    if not cmd or any(ord(c) < 32 for c in cmd):
        return None, ""
    low = cmd.lower()
    if low.startswith(("http://", "https://", "ms-settings:", "file://")):
        return None, ""

    exe_raw: Optional[str] = None
    rest = ""

    m_q = _QUOTED_UNINST_RE.match(cmd)
    if m_q:
        exe_raw = m_q.group(1).strip()
        rest = m_q.group(2).strip()
    elif os.path.isfile(cmd):
        exe_raw = cmd
    else:
        m_u = _UNQUOTED_UNINST_RE.match(cmd)
        if m_u:
            exe_raw = m_u.group(1).strip()
            rest = m_u.group(2).strip()
        else:
            parts = cmd.split(None, 1)
            head = parts[0].strip()
            head_low = head.lower()
            if head_low in _UNINSTALL_SYS_BINS:
                exe_raw = _system_exe(_UNINSTALL_SYS_BINS[head_low])
                rest = parts[1].strip() if len(parts) > 1 else ""

    if not exe_raw:
        return None, ""

    head_base = exe_raw.lower()
    if "\\" not in head_base and "/" not in head_base and head_base in _UNINSTALL_SYS_BINS:
        exe_raw = _system_exe(_UNINSTALL_SYS_BINS[head_base])

    resolved = os.path.abspath(exe_raw)
    if os.name == "nt" and not os.path.isfile(resolved):
        if wow64_flag == getattr(winreg, "KEY_WOW64_32KEY", 0):
            windir = os.environ.get("WINDIR") or r"C:\Windows"
            sys32_prefix = os.path.join(windir, "System32").lower() + "\\"
            if resolved.lower().startswith(sys32_prefix):
                alt = os.path.join(windir, "SysWOW64", resolved[len(sys32_prefix) :])
                if os.path.isfile(alt):
                    resolved = alt

    ext = os.path.splitext(resolved)[1].lower()
    if ext not in {".exe", ".com", ".bat", ".cmd"}:
        return None, ""
    if os.name == "nt" and not os.path.isfile(resolved):
        return None, ""

    cmdline = f'"{resolved}" {rest}' if rest else f'"{resolved}"'
    return resolved, cmdline


def run_uninstaller(prog: InstalledProgram) -> Tuple[bool, str]:
    if not prog.uninstall_cmd:
        return False, "Aucune commande de désinstallation fournie."
    if os.name == "nt" and prog.hive == winreg.HKEY_CURRENT_USER and is_admin():
        return False, "Par sécurité, fermez PCMopping et relancez-le sans élévation pour désinstaller une application par utilisateur."
    exe_path, cmdline = parse_uninstall_command(prog.uninstall_cmd, prog.wow64_flag)
    if not exe_path:
        return False, "Exécutable de désinstallation introuvable ou format non pris en charge."
    try:
        subprocess.Popen(cmdline, executable=exe_path, shell=False)
        return True, f"Désinstalleur lancé pour {prog.name}."
    except Exception as exc:
        return False, str(exc)


def remove_program_registry_entry(prog: InstalledProgram) -> Tuple[bool, str]:
    try:
        if not prog.is_orphaned:
            return False, "La purge est réservée aux entrées identifiées comme orphelines."
        if os.name != "nt" or prog.hive not in {winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE}:
            return False, "Ruche Registre non autorisée."
        subkey = (prog.subkey or "").replace("/", "\\").strip("\\").casefold()
        uninstall_root = r"software\microsoft\windows\currentversion\uninstall"
        allowed_flags = {0, winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY}
        if (
            not subkey.startswith(uninstall_root + "\\")
            or len(subkey.split("\\")) != len(uninstall_root.split("\\")) + 1
            or prog.wow64_flag not in allowed_flags
            or (prog.hive == winreg.HKEY_CURRENT_USER and prog.wow64_flag != 0)
        ):
            return False, "Clé Registre hors du périmètre de désinstallation autorisé."
        policy = load_managed_policy()
        if policy.disable_registry_cleaning:
            raise PolicyConfigurationError("Le nettoyage du Registre est désactivé sur ce poste.")
        audited_operation(
            "orphan_program_registry_delete",
            f"Registry\\{prog.subkey}",
            lambda: _delete_key_tree(prog.hive, prog.subkey, prog.wow64_flag),
            risk="medium",
            details=prog.name,
        )
        return True, "Entrée supprimée."
    except AuditRecordAfterOperationError as exc:
        return False, f"Entrée supprimée, mais journal incomplet : {exc}"
    except (AuditLogError, PolicyConfigurationError) as exc:
        return False, str(exc)
    except PermissionError:
        return False, "Droits administrateur requis."
    except OSError as exc:
        return False, str(exc)


# ═══════════════════════════════════════════════════════════════
#  EXTENSIONS NAVIGATEURS & TÂCHES PLANIFIÉES (PARITÉ CCLEANER PRO)
# ═══════════════════════════════════════════════════════════════


@dataclass(slots=True)
class BrowserExtension:
    browser: str
    profile: str
    ext_id: str
    name: str
    version: str
    description: str
    enabled: bool
    path: str


def _resolve_chromium_i18n(raw_text: str, version_dir: str) -> str:
    if not raw_text or not raw_text.startswith("__MSG_") or not raw_text.endswith("__"):
        return raw_text
    import json

    key_name = raw_text[6:-2]
    locales_dir = os.path.join(version_dir, "_locales")
    if not os.path.isdir(locales_dir):
        return raw_text
    for loc in ("fr", "fr_FR", "en", "en_US", "en_GB"):
        msg_path = os.path.join(locales_dir, loc, "messages.json")
        if os.path.isfile(msg_path):
            try:
                with open(msg_path, "r", encoding="utf-8", errors="replace") as f:
                    msgs = json.load(f)
                entry = msgs.get(key_name) or next((v for k, v in msgs.items() if k.lower() == key_name.lower()), None)
                if isinstance(entry, dict) and entry.get("message"):
                    return str(entry["message"]).strip()
            except Exception:
                continue
    return raw_text


def _read_chromium_disabled_ids(profile_dir: str) -> set:
    import json

    disabled = set()
    for fname in ("Secure Preferences", "Preferences"):
        pref_path = os.path.join(profile_dir, fname)
        if not os.path.isfile(pref_path):
            continue
        try:
            with open(pref_path, "r", encoding="utf-8", errors="replace") as f:
                data = json.load(f)
            settings = (data.get("extensions") or {}).get("settings") or {}
            if isinstance(settings, dict):
                for ext_id, meta in settings.items():
                    if isinstance(meta, dict) and meta.get("state", 1) == 0:
                        disabled.add(ext_id)
        except Exception:
            continue
    return disabled


def get_browser_extensions() -> List[BrowserExtension]:
    """Inventorie en lecture seule les extensions Chrome, Edge, Brave, Opera, Vivaldi et Firefox."""
    results: List[BrowserExtension] = []
    if os.name != "nt":
        return results

    import json

    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")

    chromium_roots = [
        ("Google Chrome", os.path.join(local, "Google", "Chrome", "User Data")),
        ("Microsoft Edge", os.path.join(local, "Microsoft", "Edge", "User Data")),
        ("Brave", os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")),
        ("Vivaldi", os.path.join(local, "Vivaldi", "User Data")),
        ("Opera", os.path.join(roaming, "Opera Software", "Opera Stable")),
        ("Opera GX", os.path.join(roaming, "Opera Software", "Opera GX Stable")),
    ]

    for browser_name, root_dir in chromium_roots:
        if not root_dir or not os.path.isdir(root_dir):
            continue
        profile_dirs: List[Tuple[str, str]] = []
        if os.path.isdir(os.path.join(root_dir, "Extensions")):
            profile_dirs.append(("Default", root_dir))
        try:
            for entry in os.scandir(root_dir):
                if entry.is_dir() and (entry.name == "Default" or entry.name.startswith("Profile ")):
                    ext_sub = os.path.join(entry.path, "Extensions")
                    if os.path.isdir(ext_sub):
                        profile_dirs.append((entry.name, entry.path))
        except OSError:
            pass

        seen_prof = set()
        for prof_name, prof_dir in profile_dirs:
            if prof_dir in seen_prof:
                continue
            seen_prof.add(prof_dir)
            ext_root = os.path.join(prof_dir, "Extensions")
            disabled_ids = _read_chromium_disabled_ids(prof_dir)
            try:
                for ext_entry in os.scandir(ext_root):
                    if not ext_entry.is_dir() or ext_entry.name.lower() == "temp":
                        continue
                    ext_id = ext_entry.name
                    try:
                        vers = [d for d in os.scandir(ext_entry.path) if d.is_dir()]
                        if not vers:
                            continue
                        vers.sort(key=lambda d: d.name, reverse=True)
                        vdir = vers[0].path
                        man_path = os.path.join(vdir, "manifest.json")
                        if not os.path.isfile(man_path):
                            continue
                        with open(man_path, "r", encoding="utf-8", errors="replace") as f:
                            man = json.load(f)
                        raw_name = str(man.get("name") or ext_id)
                        name = _resolve_chromium_i18n(raw_name, vdir)
                        desc = _resolve_chromium_i18n(str(man.get("description") or ""), vdir)
                        version = str(man.get("version") or vers[0].name)
                        results.append(
                            BrowserExtension(
                                browser=browser_name,
                                profile=prof_name,
                                ext_id=ext_id,
                                name=name,
                                version=version,
                                description=desc,
                                enabled=ext_id not in disabled_ids,
                                path=vdir,
                            )
                        )
                    except Exception:
                        continue
            except OSError:
                continue

    # Mozilla Firefox
    ff_profiles = os.path.join(roaming, "Mozilla", "Firefox", "Profiles")
    if os.path.isdir(ff_profiles):
        try:
            for prof in os.scandir(ff_profiles):
                if not prof.is_dir():
                    continue
                ext_json = os.path.join(prof.path, "extensions.json")
                if not os.path.isfile(ext_json):
                    continue
                try:
                    with open(ext_json, "r", encoding="utf-8", errors="replace") as f:
                        data = json.load(f)
                    for addon in data.get("addons") or []:
                        if addon.get("type") != "extension" or addon.get("location") == "app-builtin":
                            continue
                        loc_meta = addon.get("defaultLocale") or {}
                        results.append(
                            BrowserExtension(
                                browser="Firefox",
                                profile=prof.name,
                                ext_id=str(addon.get("id") or ""),
                                name=str(loc_meta.get("name") or addon.get("id") or "Extension"),
                                version=str(addon.get("version") or "—"),
                                description=str(loc_meta.get("description") or ""),
                                enabled=bool(addon.get("active", True)),
                                path=str(addon.get("path") or prof.path),
                            )
                        )
                except Exception:
                    continue
        except OSError:
            pass

    results.sort(key=lambda e: (e.browser.lower(), e.name.lower()))
    return results


@dataclass(slots=True)
class ScheduledTaskInfo:
    name: str
    task_path: str
    status: str
    next_run: str
    command: str = ""
    enabled: bool = True


def get_scheduled_tasks_list(include_microsoft: bool = False) -> List[ScheduledTaskInfo]:
    """Liste les tâches planifiées Windows via schtasks (retourne [] si le service est inaccessible)."""
    tasks: List[ScheduledTaskInfo] = []
    if os.name != "nt":
        return tasks
    import csv
    try:
        rc, out, _ = _run_cmd([_system_exe("schtasks.exe"), "/Query", "/FO", "CSV", "/NH", "/V"], timeout=15)
        if rc != 0 or not out:
            return tasks
        seen = set()
        for row in csv.reader(out.splitlines()):
            if len(row) < 9:
                continue
            task_path = row[1].strip() if len(row) > 1 else ""
            if not task_path or not task_path.startswith("\\"):
                continue
            if not include_microsoft and task_path.lower().startswith("\\microsoft\\"):
                continue
            if task_path in seen:
                continue
            seen.add(task_path)
            next_run = row[2].strip() if len(row) > 2 else ""
            status = row[3].strip() if len(row) > 3 else ""
            cmd = row[8].strip() if len(row) > 8 else ""
            disabled = any(k in status.lower() for k in ("disabled", "désactiv"))
            tasks.append(
                ScheduledTaskInfo(
                    name=task_path.rsplit("\\", 1)[-1],
                    task_path=task_path,
                    status=status or "—",
                    next_run=next_run or "—",
                    command=cmd,
                    enabled=not disabled,
                )
            )
    except Exception:
        return []

    tasks.sort(key=lambda t: t.name.lower())
    return tasks


def set_scheduled_task_enabled(task_path: str, enable: bool) -> Tuple[bool, str]:
    if os.name != "nt":
        return False, "Windows uniquement"
    if not task_path or not task_path.startswith("\\") or not _is_safe_task_identifier(task_path):
        return False, "Chemin de tâche planifiée invalide."
    flag = "/ENABLE" if enable else "/DISABLE"
    try:
        rc, out, err = _run_cmd([_system_exe("schtasks.exe"), "/Change", "/TN", task_path, flag], timeout=10)
        return rc == 0, (out or err or ("Activée" if enable else "Désactivée"))
    except Exception as exc:
        return False, str(exc)


# ═══════════════════════════════════════════════════════════════
#  BROYEUR DE FICHIERS & NETTOYEUR D'ESPACE LIBRE SÉCURISÉ
# ═══════════════════════════════════════════════════════════════


def shred_file(path: str, passes: int = 3) -> int:
    """Réécrit un fichier sur disque (aléatoire / zéros / 0xFF) puis le supprime. Retourne la taille."""
    if not 1 <= passes <= 35:
        raise ValueError("Le nombre de passes doit être compris entre 1 et 35.")
    if os.path.islink(path):
        if os.path.isdir(path):
            os.rmdir(path)
        else:
            os.remove(path)
        return 0
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    if os.stat(path, follow_symlinks=False).st_nlink > 1:
        raise OSError("Broyage refusé : le fichier possède plusieurs liens physiques.")
    size = os.path.getsize(path)
    chunk_size = 1024 * 1024

    try:
        os.chmod(path, 0o666)
    except OSError:
        pass

    if size > 0:
        with open(path, "r+b", buffering=0) as f:
            for p in range(max(1, passes)):
                f.seek(0)
                remaining = size
                while remaining > 0:
                    to_write = min(chunk_size, remaining)
                    if p == passes - 1:
                        buf = b"\x00" * to_write
                    elif p % 2 == 1:
                        buf = b"\xff" * to_write
                    else:
                        buf = secrets.token_bytes(to_write)
                    f.write(buf)
                    remaining -= to_write
                f.flush()
                os.fsync(f.fileno())

    # Obfusquer le nom dans la table MFT avant suppression
    parent = os.path.dirname(path)
    obfuscated = os.path.join(parent, secrets.token_hex(12) + ".del")
    try:
        os.rename(path, obfuscated)
    except OSError:
        os.remove(path)
    else:
        os.remove(obfuscated)
    return size


def _is_reparse_point(path: str) -> bool:
    """Retourne True si le chemin est un lien symbolique ou une jonction NTFS."""
    if os.path.islink(path):
        return True
    if os.name == "nt":
        try:
            attrs = getattr(os.lstat(path), "st_file_attributes", 0)
            return bool(attrs & 0x0400)
        except OSError:
            return False
    return False


def shred_path(
    target_path: str,
    passes: int = 3,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
) -> Tuple[int, int, List[str]]:
    """Détruit de manière irréversible un fichier ou tout un dossier."""
    if not 1 <= passes <= 35:
        raise ValueError("Le nombre de passes doit être compris entre 1 et 35.")
    if _is_reparse_point(target_path):
        try:
            if os.path.isdir(target_path):
                os.rmdir(target_path)
            else:
                os.remove(target_path)
            return 1, 0, []
        except OSError as exc:
            return 0, 0, [f"{os.path.basename(target_path)} : {exc}"]
    files: List[str] = []
    errors: List[str] = []
    if os.path.isfile(target_path):
        files = [target_path]
    elif os.path.isdir(target_path):
        def on_walk_error(exc: OSError) -> None:
            errors.append(f"{exc.filename or target_path} : {exc}")

        for root, dirnames, filenames in os.walk(target_path, onerror=on_walk_error):
            # Ne jamais descendre dans une jonction NTFS / symlink pour éviter de broyer hors périmètre.
            safe_dirs: List[str] = []
            for dn in dirnames:
                dp = os.path.join(root, dn)
                if _is_reparse_point(dp):
                    errors.append(f"{dn} : jonction ou lien symbolique ignoré par sécurité")
                else:
                    safe_dirs.append(dn)
            dirnames[:] = safe_dirs
            for fn in filenames:
                files.append(os.path.join(root, fn))
    else:
        return 0, 0, [f"Cible introuvable : {target_path}"]

    total = len(files)
    deleted = 0
    freed = 0

    for idx, fp in enumerate(files, 1):
        if progress_cb:
            progress_cb(idx, total, fp)
        try:
            freed += shred_file(fp, passes=passes)
            deleted += 1
        except (OSError, ValueError) as exc:
            errors.append(f"{os.path.basename(fp)} : {exc}")

    if os.path.isdir(target_path) and not errors:
        try:
            shutil.rmtree(target_path)
        except OSError as exc:
            errors.append(f"Dossier : {exc}")

    return deleted, freed, errors


def wipe_free_space(
    drive: str,
    cancel_event: Optional[threading.Event] = None,
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    reserve_bytes: int = 256 * 1024 * 1024,
    max_bytes: Optional[int] = None,
) -> Tuple[int, str]:
    """
    Nettoie uniquement l'espace libre d'un lecteur (façon CCleaner Drive Wiper - Free Space Only)
    en écrivant des zéros dans un fichier temporaire jusqu'à conserver au moins `reserve_bytes`.
    Le fichier temporaire est toujours supprimé en fin d'opération ou d'annulation.
    """
    norm_drive = os.path.abspath(drive)
    if not os.path.exists(norm_drive):
        return 0, f"Lecteur ou dossier introuvable : {drive}"

    usage = shutil.disk_usage(norm_drive)
    target_bytes = max(0, usage.free - max(0, reserve_bytes))
    if max_bytes is not None:
        target_bytes = min(target_bytes, max(0, max_bytes))

    if target_bytes <= 0:
        return 0, "Espace libre insuffisant sous le seuil de réserve de sécurité."

    # Choisir un répertoire temporaire inscriptible sur le même lecteur
    drv_root, _ = os.path.splitdrive(norm_drive)
    candidate_bases = [norm_drive]
    sys_temp = tempfile.gettempdir()
    temp_drv, _ = os.path.splitdrive(os.path.abspath(sys_temp))
    if drv_root and temp_drv.lower() == drv_root.lower():
        candidate_bases.append(sys_temp)

    wipe_dir = None
    for base in candidate_bases:
        if os.path.islink(base):
            continue
        try:
            cand = tempfile.mkdtemp(prefix="PCMopping_WipeFree_", dir=base)
            if os.path.islink(cand):
                try:
                    os.rmdir(cand)
                except OSError:
                    pass
                continue
            wipe_probe = os.path.join(cand, "probe.tmp")
            pfd = os.open(
                wipe_probe,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                0o600,
            )
            try:
                os.write(pfd, b"\x00")
            finally:
                os.close(pfd)
            os.remove(wipe_probe)
            wipe_dir = cand
            break
        except OSError:
            continue

    if not wipe_dir:
        return 0, f"Impossible d'écrire sur {norm_drive} (droits insuffisants)."

    chunk_size = 4 * 1024 * 1024
    zero_buf = b"\x00" * chunk_size
    written = 0
    cancelled = False
    wipe_file = os.path.join(wipe_dir, f"wipe_free_{secrets.token_hex(4)}.tmp")

    try:
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        wfd = os.open(wipe_file, open_flags, 0o600)
        try:
            f = os.fdopen(wfd, "wb", buffering=0)
        except Exception:
            os.close(wfd)
            raise
        with f:
            while written < target_bytes:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    break
                to_write = min(chunk_size, target_bytes - written)
                try:
                    f.write(zero_buf if to_write == chunk_size else (b"\x00" * to_write))
                except OSError:
                    break
                written += to_write
                if progress_cb:
                    progress_cb(written, target_bytes, f"Écriture zéros sur {drv_root or norm_drive}…")
            try:
                f.flush()
                os.fsync(f.fileno())
            except OSError:
                pass
    finally:
        try:
            if os.path.exists(wipe_file):
                os.remove(wipe_file)
        except OSError:
            pass
        shutil.rmtree(wipe_dir, ignore_errors=True)

    if cancelled:
        return written, f"Effacement espace libre annulé ({written} octets écrits et nettoyés)."
    return written, f"Espace libre nettoyé avec succès ({written} octets réécrits en zéros)."


# ═══════════════════════════════════════════════════════════════
#  MONITEUR DE PROCESSUS
# ═══════════════════════════════════════════════════════════════


@dataclass(slots=True)
class ProcessInfo:
    pid: int
    name: str
    cpu_pct: float
    mem_mb: float
    exe: str
    is_critical: bool


def get_running_processes(limit: int = 150) -> List[ProcessInfo]:
    procs: List[ProcessInfo] = []
    try:
        import psutil
    except ImportError:
        return procs

    sys_drive = os.environ.get("SystemDrive", "C:")
    logical_cpus = max(1, psutil.cpu_count(logical=True) or 1)

    with _PROC_CACHE_LOCK:
        need_prime = len(_PROC_CACHE) == 0
        alive_pids = set()
        raw_list: List[Tuple[int, Any]] = []

        for p in psutil.process_iter(["pid", "name", "memory_info", "exe"]):
            try:
                pid = int(p.pid)
                alive_pids.add(pid)
                cached = _PROC_CACHE.get(pid)
                if cached is None:
                    _PROC_CACHE[pid] = p
                    p.cpu_percent(interval=None)
                    cached = p
                raw_list.append((pid, cached))
            except Exception:
                continue

        stale = [pid for pid in _PROC_CACHE if pid not in alive_pids]
        for pid in stale:
            _PROC_CACHE.pop(pid, None)

        if need_prime and raw_list:
            time.sleep(0.05)

        for pid, p in raw_list:
            try:
                info = p.info if hasattr(p, "info") and p.info else {}
                name = info.get("name") or p.name() or "?"
                mem_info = info.get("memory_info") or p.memory_info()
                mem_mb = (mem_info.rss / (1024 * 1024)) if mem_info else 0.0
                cpu_raw = float(p.cpu_percent(interval=None) or 0.0)
                cpu = min(100.0, round(cpu_raw / logical_cpus, 1))
                exe = info.get("exe") or ""
                if exe.startswith("\\") and not exe.startswith("\\\\") and os.path.exists(sys_drive + exe):
                    exe = sys_drive + exe
                crit = name.lower() in _CRITICAL_PROCESS_NAMES or pid <= 4
                procs.append(
                    ProcessInfo(
                        pid=pid,
                        name=name,
                        cpu_pct=cpu,
                        mem_mb=mem_mb,
                        exe=exe,
                        is_critical=crit,
                    )
                )
            except Exception:
                continue

    procs.sort(key=lambda x: x.mem_mb, reverse=True)
    return procs[:limit]


def terminate_process(pid: int) -> Tuple[bool, str]:
    try:
        import psutil

        proc = psutil.Process(pid)
        if proc.name().lower() in _CRITICAL_PROCESS_NAMES or pid <= 4:
            return False, "Processus système critique protégé."
        proc.terminate()
        proc.wait(timeout=3)
        return True, f"Processus {pid} arrêté."
    except Exception as exc:
        return False, str(exc)
