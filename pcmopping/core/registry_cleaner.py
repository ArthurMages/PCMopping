"""
PCMopping - Nettoyeur de Registre Windows sécurisé (winreg pur Python)
Scanne les entrées orphelines vérifiables sur disque et génère automatiquement
une sauvegarde .reg (Windows Registry Editor Version 5.00) avant toute suppression.
"""

import os
import re
import secrets
import tempfile
import threading
import time
import winreg
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from pcmopping.core.audit import (
    AuditLogError,
    AuditRecordAfterOperationError,
    audited_operation,
)
from pcmopping.core.config import get_backup_dir
from pcmopping.core.enterprise_policy import ManagedPolicy, PolicyConfigurationError, load_managed_policy

_QUOTED_TOKEN_RE = re.compile(r'^\s*"([^"\r\n]+)"(.*)$')
_UNQUOTED_EXE_RE = re.compile(
    r'^\s*([A-Za-z]:\\[^\r\n]+?\.(?:exe|dll|cpl|msc|bat|cmd|vbs|ps1|lnk|msi|hta|scr))(?=$|\s|,|")(.*)$',
    re.IGNORECASE,
)
_DRIVE_FILE_RE = re.compile(r"^[A-Za-z]:\\.+")
_TRAILING_RES_IDX_RE = re.compile(r",\s*-?\d+$")
_UNEXPANDED_VAR_RE = re.compile(r"^%[A-Za-z0-9_()]+%")

_LAUNCHER_NAMES = {
    "rundll32.exe",
    "rundll32",
    "regsvr32.exe",
    "regsvr32",
    "cmd.exe",
    "cmd",
    "wscript.exe",
    "wscript",
    "cscript.exe",
    "cscript",
    "mshta.exe",
    "mshta",
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
}

HIVE_NAMES = {
    winreg.HKEY_CURRENT_USER: "HKEY_CURRENT_USER",
    winreg.HKEY_LOCAL_MACHINE: "HKEY_LOCAL_MACHINE",
    winreg.HKEY_CLASSES_ROOT: "HKEY_CLASSES_ROOT",
}


@dataclass(slots=True)
class RegistryIssue:
    category: str
    icon: str
    hive: int
    hive_name: str
    subkey: str
    value_name: Optional[str]  # None => supprimer la sous-clé entière ; str => supprimer la valeur
    value_data: str
    reason: str
    risk: str = "low"
    selected: bool = True
    wow64_flag: int = 0

    @property
    def full_key_path(self) -> str:
        base = f"{self.hive_name}\\{self.subkey}"
        return f"{base} -> [{self.value_name}]" if self.value_name is not None else base


def _extract_payload_from_args(launcher: str, args_str: str) -> Optional[str]:
    """Extrait le fichier cible réel derrière rundll32, regsvr32, cmd /c, wscript, powershell…"""
    rest = (args_str or "").strip()
    if not rest:
        return None

    if launcher in ("rundll32.exe", "rundll32", "regsvr32.exe", "regsvr32"):
        # Ignorer les drapeaux (/s, /u, /i, -n...) au début
        while rest.startswith(("/", "-")):
            parts = rest.split(None, 1)
            rest = parts[1].strip() if len(parts) > 1 else ""
        if not rest:
            return None
        qm = _QUOTED_TOKEN_RE.match(rest)
        if qm:
            cand = qm.group(1).strip()
            return os.path.normpath(cand) if _DRIVE_FILE_RE.match(cand) else None
        # Unquoted: path.dll,EntryPoint ou path.dll EntryPoint
        m = re.match(
            r'^([A-Za-z]:\\[^\r\n,]+?\.(?:dll|cpl|ocx|exe))(?=,|\s|$)',
            rest,
            re.IGNORECASE,
        )
        if m:
            return os.path.normpath(m.group(1).strip())
        return None

    if launcher in ("cmd.exe", "cmd"):
        m = re.search(r'(?:^|\s)/[ck]\s+(.+)$', rest, re.IGNORECASE)
        if not m:
            return None
        inner = m.group(1).strip()
        # Ignorer commandes internes ou redirections sans chemin disque explicite
        if inner.startswith('"') or _DRIVE_FILE_RE.match(inner):
            return _extract_local_target(inner, is_path_only=False)
        return None

    if launcher in ("wscript.exe", "wscript", "cscript.exe", "cscript", "mshta.exe", "mshta"):
        while rest.startswith(("/", "-")):
            parts = rest.split(None, 1)
            rest = parts[1].strip() if len(parts) > 1 else ""
        if not rest:
            return None
        qm = _QUOTED_TOKEN_RE.match(rest)
        if qm:
            cand = qm.group(1).strip()
            return os.path.normpath(cand) if _DRIVE_FILE_RE.match(cand) else None
        m = re.match(
            r'^([A-Za-z]:\\[^\r\n]+?\.(?:vbs|vbe|js|jse|wsf|wsh|hta|exe))(?=$|\s|")',
            rest,
            re.IGNORECASE,
        )
        if m:
            return os.path.normpath(m.group(1).strip())
        return None

    if launcher in ("powershell.exe", "powershell", "pwsh.exe", "pwsh"):
        m = re.search(r'(?:^|\s)-f(?:ile)?\s+("([^"\r\n]+)"|([A-Za-z]:\\\S+))', rest, re.IGNORECASE)
        if m:
            cand = (m.group(2) or m.group(3) or "").strip()
            return os.path.normpath(cand) if _DRIVE_FILE_RE.match(cand) else None
        return None

    return None


def _extract_local_target(raw: str, is_path_only: bool = False) -> Optional[str]:
    """Extrait un chemin local Windows (X:\\...) depuis une valeur de registre ou ligne de commande."""
    if not raw or not isinstance(raw, str):
        return None
    expanded = os.path.expandvars(raw.strip())
    if not expanded or _UNEXPANDED_VAR_RE.match(expanded):
        return None

    if is_path_only:
        cleaned = expanded.strip()
        if cleaned.startswith("@") and len(cleaned) > 3 and cleaned[2:4] == ":\\":
            cleaned = cleaned[1:]
        if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
            cleaned = cleaned[1:-1].strip()
        else:
            cleaned = _TRAILING_RES_IDX_RE.sub("", cleaned).strip().strip('"').strip()
        if _DRIVE_FILE_RE.match(cleaned) and not _UNEXPANDED_VAR_RE.match(cleaned):
            return os.path.normpath(cleaned)
        return None

    # 1. Commande commençant par un chemin entre guillemets (préserve les virgules internes !)
    qm = _QUOTED_TOKEN_RE.match(expanded)
    if qm:
        primary = qm.group(1).strip()
        remainder = qm.group(2).strip()
        base = os.path.basename(primary).lower()
        if base in _LAUNCHER_NAMES:
            payload = _extract_payload_from_args(base, remainder)
            if payload:
                return payload
        if _DRIVE_FILE_RE.match(primary):
            return os.path.normpath(primary)
        return None

    # 2. Commande non quotée commençant par X:\...\app.exe ...
    um = _UNQUOTED_EXE_RE.match(expanded)
    if um:
        primary = um.group(1).strip()
        remainder = um.group(2).strip()
        base = os.path.basename(primary).lower()
        if base in _LAUNCHER_NAMES:
            payload = _extract_payload_from_args(base, remainder)
            if payload:
                return payload
        return os.path.normpath(primary)

    # 3. Lanceur sans chemin complet (ex: rundll32.exe "C:\...",Entry ou cmd /c "C:\...")
    parts = expanded.split(None, 1)
    if parts:
        base = os.path.basename(parts[0].strip('"')).lower()
        if base in _LAUNCHER_NAMES and len(parts) > 1:
            payload = _extract_payload_from_args(base, parts[1])
            if payload:
                return payload

    # 4. Chemin brut sans extension explicite (ex: InstallLocation ou App Paths vers un dossier)
    cleaned = expanded.strip()
    if cleaned.startswith("@") and len(cleaned) > 3 and cleaned[2:4] == ":\\":
        cleaned = cleaned[1:]
    cleaned = _TRAILING_RES_IDX_RE.sub("", cleaned).strip().strip('"').strip()
    if _DRIVE_FILE_RE.match(cleaned):
        return os.path.normpath(cleaned)
    return None


def _exists_with_wow64(path: str, wow64_flag: int = 0) -> bool:
    if os.path.exists(path):
        return True
    # Tolérer les chemins d'exécutables sans suffixe .exe
    _, ext = os.path.splitext(path)
    if not ext and os.path.exists(path + ".exe"):
        return True

    if wow64_flag & winreg.KEY_WOW64_32KEY:
        lower = path.lower()
        if "\\windows\\system32\\" in lower:
            alt = re.sub(r"(?i)\\windows\\system32\\", r"\\Windows\\SysWOW64\\", path, count=1)
            if os.path.exists(alt):
                return True
        if "\\program files\\" in lower:
            alt = re.sub(r"(?i)\\program files\\", r"\\Program Files (x86)\\", path, count=1)
            if os.path.exists(alt):
                return True
    return False


_PROTECTED_REG_EXACT = {
    "software",
    "software\\microsoft",
    "software\\microsoft\\windows",
    "software\\microsoft\\windows\\currentversion",
    "software\\microsoft\\windows\\currentversion\\uninstall",
    "software\\microsoft\\windows\\currentversion\\app paths",
    "software\\microsoft\\windows\\currentversion\\run",
    "software\\microsoft\\windows\\currentversion\\shareddlls",
    "software\\classes",
    "software\\classes\\clsid",
}

_PROTECTED_REG_PREFIXES = (
    "system\\",
    "hardware\\",
    "sam\\",
    "security\\",
    "software\\microsoft\\windows nt\\",
    "software\\microsoft\\windows\\currentversion\\component based servicing",
    "software\\classes\\clsid\\",
)

_PROTECTED_VALUE_NAMES = {
    "securityhealth",
    "windowsdefender",
}


def _is_protected_registry_target(issue: RegistryIssue) -> bool:
    """Empêche toute suppression de clés système Windows critiques."""
    norm_sub = (issue.subkey or "").strip("\\").lower()
    if not norm_sub or norm_sub in _PROTECTED_REG_EXACT:
        return True
    if any(norm_sub.startswith(p) for p in _PROTECTED_REG_PREFIXES):
        return True
    if issue.value_name is None and norm_sub.count("\\") < 2:
        return True
    if issue.value_name and issue.value_name.strip().lower() in _PROTECTED_VALUE_NAMES:
        return True
    return False


def _is_allowed_registry_target(issue: RegistryIssue) -> bool:
    """Restrict deletions to the specific registry locations scanned by PCMopping."""
    if issue.hive not in HIVE_NAMES or issue.hive_name != HIVE_NAMES[issue.hive]:
        return False
    if issue.wow64_flag not in {0, winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY}:
        return False
    if issue.hive == winreg.HKEY_CURRENT_USER and issue.wow64_flag != 0:
        return False

    subkey = (issue.subkey or "").replace("/", "\\").strip("\\").casefold()
    exact_value_roots = {
        "Démarrage fantôme": (
            winreg.HKEY_CURRENT_USER,
            r"software\microsoft\windows\currentversion\run",
        ),
        "Cache MUI obsolète": (
            winreg.HKEY_CURRENT_USER,
            r"software\classes\local settings\software\microsoft\windows\shell\muicache",
        ),
        "DLL partagée absente": (
            winreg.HKEY_LOCAL_MACHINE,
            r"software\microsoft\windows\currentversion\shareddlls",
        ),
        "Historique Exécuter (Win+R)": (
            winreg.HKEY_CURRENT_USER,
            r"software\microsoft\windows\currentversion\explorer\runmru",
        ),
        "Chemins tapés Explorateur": (
            winreg.HKEY_CURRENT_USER,
            r"software\microsoft\windows\currentversion\explorer\typedpaths",
        ),
    }
    if issue.category in exact_value_roots:
        hive, root = exact_value_roots[issue.category]
        return issue.hive == hive and subkey == root and issue.value_name is not None

    child_key_roots = {
        "Désinstallation orpheline": r"software\microsoft\windows\currentversion\uninstall",
        "App Path invalide": r"software\microsoft\windows\currentversion\app paths",
    }
    root = child_key_roots.get(issue.category)
    if root is None:
        return False
    return (
        issue.hive in {winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE}
        and issue.value_name is None
        and subkey.startswith(root + "\\")
        and len(subkey.split("\\")) == len(root.split("\\")) + 1
    )


def _is_missing_local_file(path: Optional[str], wow64_flag: int = 0) -> bool:
    if not path:
        return False
    drive, _ = os.path.splitdrive(path)
    if not drive or not os.path.exists(drive + "\\"):
        return False
    lower = path.lower()
    if (
        "\\windows\\system32\\msiexec" in lower
        or "\\windows\\syswow64\\msiexec" in lower
        or "\\windows\\installer\\" in lower
        or "\\windows\\winsxs\\" in lower
        or "\\windows\\servicing\\" in lower
    ):
        return False
    return not _exists_with_wow64(path, wow64_flag)


def _reg_header(hive_name: str, subkey: str, wow64_flag: int = 0) -> str:
    adj_subkey = subkey
    if (
        hive_name == "HKEY_LOCAL_MACHINE"
        and (wow64_flag & winreg.KEY_WOW64_32KEY)
        and subkey.lower().startswith("software\\")
        and "wow6432node" not in subkey.lower()
    ):
        adj_subkey = "SOFTWARE\\WOW6432Node\\" + subkey[len("SOFTWARE\\") :]
    return f"[{hive_name}\\{adj_subkey}]"


def _format_reg_value(name: str, data: Any, reg_type: int) -> str:
    val_lbl = "@" if name == "" else '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'
    if reg_type == winreg.REG_SZ:
        text = "" if data is None else str(data)
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'{val_lbl}="{escaped}"'
    if reg_type == winreg.REG_EXPAND_SZ:
        text = "" if data is None else str(data)
        raw_bytes = (text + "\x00").encode("utf-16-le")
        hex_bytes = ",".join(f"{b:02x}" for b in raw_bytes)
        return f"{val_lbl}=hex(2):{hex_bytes}"
    if reg_type == winreg.REG_DWORD:
        return f"{val_lbl}=dword:{int(data) & 0xFFFFFFFF:08x}"
    if reg_type == getattr(winreg, "REG_QWORD", 11):
        raw_bytes = (int(data) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        hex_bytes = ",".join(f"{b:02x}" for b in raw_bytes)
        return f"{val_lbl}=hex(b):{hex_bytes}"
    if reg_type == winreg.REG_MULTI_SZ:
        items = list(data) if isinstance(data, (list, tuple)) else ([str(data)] if data else [])
        joined = ("\x00".join(str(x) for x in items) + "\x00\x00") if items else "\x00"
        raw_bytes = joined.encode("utf-16-le")
        hex_bytes = ",".join(f"{b:02x}" for b in raw_bytes)
        return f"{val_lbl}=hex(7):{hex_bytes}"
    if isinstance(data, (bytes, bytearray)):
        hex_bytes = ",".join(f"{b:02x}" for b in data)
        if reg_type == winreg.REG_BINARY:
            return f"{val_lbl}=hex:{hex_bytes}"
        return f"{val_lbl}=hex({reg_type:x}):{hex_bytes}"
    escaped = str(data).replace("\\", "\\\\").replace('"', '\\"')
    return f'{val_lbl}="{escaped}"'


def _export_key_tree_lines(
    hive: int,
    hive_name: str,
    subkey: str,
    wow64_flag: int,
    lines: List[str],
    exported_keys: set,
) -> None:
    header = _reg_header(hive_name, subkey, wow64_flag)
    if header in exported_keys:
        return
    exported_keys.add(header)
    access = winreg.KEY_READ | wow64_flag
    with winreg.OpenKey(hive, subkey, 0, access) as key:
        lines.append(header)
        sub_cnt, val_cnt, _ = winreg.QueryInfoKey(key)
        for i in range(val_cnt):
            vname, vdata, vtype = winreg.EnumValue(key, i)
            lines.append(_format_reg_value(vname, vdata, vtype))
        lines.append("")
        for j in range(sub_cnt):
            try:
                child = winreg.EnumKey(key, j)
                _export_key_tree_lines(hive, hive_name, f"{subkey}\\{child}", wow64_flag, lines, exported_keys)
            except OSError:
                continue


def export_reg_backup(issues: List[RegistryIssue]) -> Optional[str]:
    """Exporte les clés/valeurs ciblées vers un fichier .reg restaurable avant suppression."""
    if not issues or os.name != "nt":
        return None
    bdir = get_backup_dir()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    out_path = os.path.join(bdir, f"registry_backup_{stamp}_{secrets.token_hex(3)}.reg")

    lines = ["Windows Registry Editor Version 5.00", ""]
    exported_keys = set()
    grouped_values: Dict[str, List[str]] = {}
    seen_values = set()

    for issue in issues:
        access = winreg.KEY_READ | issue.wow64_flag
        try:
            if issue.value_name is None:
                _export_key_tree_lines(issue.hive, issue.hive_name, issue.subkey, issue.wow64_flag, lines, exported_keys)
            else:
                header = _reg_header(issue.hive_name, issue.subkey, issue.wow64_flag)
                dedup_v = (header, issue.value_name)
                if dedup_v in seen_values:
                    continue
                with winreg.OpenKey(issue.hive, issue.subkey, 0, access) as key:
                    vdata, vtype = winreg.QueryValueEx(key, issue.value_name)
                seen_values.add(dedup_v)
                grouped_values.setdefault(header, []).append(_format_reg_value(issue.value_name, vdata, vtype))
        except OSError:
            continue

    for header, val_lines in grouped_values.items():
        if header in exported_keys:
            continue
        lines.append(header)
        lines.extend(val_lines)
        lines.append("")

    if len(lines) <= 2:
        return None

    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".regbak-", suffix=".tmp", dir=bdir)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-16", newline="") as f:
            f.write("\r\n".join(lines) + "\r\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise
    return out_path


def _delete_key_tree(hive: int, subkey: str, wow64_flag: int = 0) -> None:
    """Supprime récursivement une sous-clé et ses éventuelles sous-clés enfants."""
    access = winreg.KEY_READ | winreg.KEY_WRITE | wow64_flag
    with winreg.OpenKey(hive, subkey, 0, access) as key:
        while True:
            try:
                child = winreg.EnumKey(key, 0)
            except OSError:
                break
            _delete_key_tree(hive, f"{subkey}\\{child}", wow64_flag)
    parent_path, child_name = subkey.rsplit("\\", 1)
    with winreg.OpenKey(hive, parent_path, 0, winreg.KEY_ALL_ACCESS | wow64_flag) as parent_key:
        winreg.DeleteKey(parent_key, child_name)


class RegistryCleaner:
    """Analyseur et nettoyeur sécurisé du Registre Windows."""

    def __init__(self):
        self.issues: List[RegistryIssue] = []
        self.is_scanning: bool = False
        self.keys_checked: int = 0
        self.current_section: str = ""
        self.duration_sec: float = 0.0
        self._cancel = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start_scan(self, include_mru: bool = False) -> None:
        if self.is_scanning or os.name != "nt":
            return
        self.issues = []
        self.keys_checked = 0
        self.current_section = "Initialisation…"
        self.duration_sec = 0.0
        self._cancel.clear()
        self.is_scanning = True
        self._thread = threading.Thread(target=self._worker, args=(include_mru,), daemon=True)
        self._thread.start()

    def cancel(self) -> None:
        self._cancel.set()

    def _worker(self, include_mru: bool) -> None:
        t0 = time.time()
        try:
            self._scan_uninstall_orphans()
            if not self._cancel.is_set():
                self._scan_app_paths()
            if not self._cancel.is_set():
                self._scan_mui_cache()
            if not self._cancel.is_set():
                self._scan_dead_startup()
            if not self._cancel.is_set():
                self._scan_shared_dlls()
            if include_mru and not self._cancel.is_set():
                self._scan_mru()
        finally:
            self.duration_sec = round(time.time() - t0, 2)
            self.is_scanning = False

    def _scan_uninstall_orphans(self) -> None:
        self.current_section = "Entrées de désinstallation orphelines…"
        targets = [
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 0),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", winreg.KEY_WOW64_32KEY),
        ]
        for hive, subkey, wflag in targets:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | wflag) as key:
                    cnt = winreg.QueryInfoKey(key)[0]
                    for i in range(cnt):
                        if self._cancel.is_set():
                            return
                        try:
                            name = winreg.EnumKey(key, i)
                            self.keys_checked += 1
                            full_sub = f"{subkey}\\{name}"
                            with winreg.OpenKey(hive, full_sub, 0, winreg.KEY_READ | wflag) as sk:
                                try:
                                    sys_comp, _ = winreg.QueryValueEx(sk, "SystemComponent")
                                    if sys_comp == 1:
                                        continue
                                except OSError:
                                    pass
                                try:
                                    winreg.QueryValueEx(sk, "ParentKeyName")
                                    continue  # Correctif / sous-composant rattaché à un produit parent
                                except OSError:
                                    pass
                                try:
                                    disp, _ = winreg.QueryValueEx(sk, "DisplayName")
                                except OSError:
                                    continue

                                inst_loc = ""
                                uninst = ""
                                quiet_uninst = ""
                                try:
                                    inst_loc, _ = winreg.QueryValueEx(sk, "InstallLocation")
                                except OSError:
                                    pass
                                try:
                                    uninst, _ = winreg.QueryValueEx(sk, "UninstallString")
                                except OSError:
                                    pass
                                if not uninst:
                                    try:
                                        quiet_uninst, _ = winreg.QueryValueEx(sk, "QuietUninstallString")
                                    except OSError:
                                        pass

                                target_exe = _extract_local_target(str(uninst or quiet_uninst), is_path_only=False)
                                loc_path = _extract_local_target(str(inst_loc), is_path_only=True) if inst_loc else None

                                missing = False
                                detail = ""
                                if target_exe and _is_missing_local_file(target_exe, wow64_flag=wflag):
                                    if not loc_path or not _exists_with_wow64(loc_path, wflag):
                                        missing = True
                                        detail = f"Désinstalleur absent : {target_exe}"
                                elif loc_path and _is_missing_local_file(loc_path, wow64_flag=wflag) and not target_exe:
                                    missing = True
                                    detail = f"Dossier absent : {loc_path}"

                                if missing:
                                    self.issues.append(
                                        RegistryIssue(
                                            category="Désinstallation orpheline",
                                            icon="📦",
                                            hive=hive,
                                            hive_name=HIVE_NAMES[hive],
                                            subkey=full_sub,
                                            value_name=None,
                                            value_data=str(disp),
                                            reason=detail,
                                            risk="medium",
                                            selected=False,
                                            wow64_flag=wflag,
                                        )
                                    )
                        except OSError:
                            continue
            except OSError:
                continue

    def _scan_app_paths(self) -> None:
        self.current_section = "Chemins d'applications (App Paths)…"
        subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
        targets = [
            (winreg.HKEY_CURRENT_USER, 0),
            (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
        ]
        seen = set()
        for hive, wflag in targets:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | wflag) as key:
                    cnt = winreg.QueryInfoKey(key)[0]
                    for i in range(cnt):
                        if self._cancel.is_set():
                            return
                        try:
                            app_name = winreg.EnumKey(key, i)
                            self.keys_checked += 1
                            full_sub = f"{subkey}\\{app_name}"
                            with winreg.OpenKey(hive, full_sub, 0, winreg.KEY_READ | wflag) as sk:
                                val, _ = winreg.QueryValueEx(sk, "")
                                target = _extract_local_target(str(val), is_path_only=False)
                                if target and _is_missing_local_file(target, wow64_flag=wflag):
                                    dedup = (hive, app_name.lower(), target.lower())
                                    if dedup in seen:
                                        continue
                                    seen.add(dedup)
                                    self.issues.append(
                                        RegistryIssue(
                                            category="App Path invalide",
                                            icon="🔗",
                                            hive=hive,
                                            hive_name=HIVE_NAMES[hive],
                                            subkey=full_sub,
                                            value_name=None,
                                            value_data=str(val),
                                            reason=f"Exécutable manquant : {target}",
                                            risk="low",
                                            selected=True,
                                            wow64_flag=wflag,
                                        )
                                    )
                        except OSError:
                            continue
            except OSError:
                continue

    def _scan_mui_cache(self) -> None:
        self.current_section = "Cache MUI d'applications obsolètes…"
        subkey = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
                _, val_cnt, _ = winreg.QueryInfoKey(key)
                for i in range(val_cnt):
                    if self._cancel.is_set():
                        return
                    try:
                        vname, vdata, _ = winreg.EnumValue(key, i)
                        self.keys_checked += 1
                        if vname == "LangID" or not vname:
                            continue
                        raw_path = vname.split(".FriendlyAppName")[0].split(".ApplicationCompany")[0]
                        target = _extract_local_target(raw_path, is_path_only=True)
                        if target and _is_missing_local_file(target):
                            self.issues.append(
                                RegistryIssue(
                                    category="Cache MUI obsolète",
                                    icon="👻",
                                    hive=winreg.HKEY_CURRENT_USER,
                                    hive_name="HKEY_CURRENT_USER",
                                    subkey=subkey,
                                    value_name=vname,
                                    value_data=str(vdata),
                                    reason=f"Application supprimée : {target}",
                                    risk="low",
                                    selected=True,
                                )
                            )
                    except OSError:
                        continue
        except OSError:
            pass

    def _scan_dead_startup(self) -> None:
        self.current_section = "Entrées de démarrage fantômes…"
        targets = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", winreg.KEY_WOW64_64KEY),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", winreg.KEY_WOW64_32KEY),
        ]
        for hive, subkey, wflag in targets:
            try:
                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | wflag) as key:
                    _, val_cnt, _ = winreg.QueryInfoKey(key)
                    for i in range(val_cnt):
                        if self._cancel.is_set():
                            return
                        try:
                            vname, vdata, _ = winreg.EnumValue(key, i)
                            self.keys_checked += 1
                            target = _extract_local_target(str(vdata), is_path_only=False)
                            if target and _is_missing_local_file(target, wow64_flag=wflag):
                                self.issues.append(
                                    RegistryIssue(
                                        category="Démarrage fantôme",
                                        icon="🚀",
                                        hive=hive,
                                        hive_name=HIVE_NAMES[hive],
                                        subkey=subkey,
                                        value_name=vname,
                                        value_data=str(vdata),
                                        reason=f"Programme manquant : {target}",
                                        risk="low",
                                        selected=True,
                                        wow64_flag=wflag,
                                    )
                                )
                        except OSError:
                            continue
            except OSError:
                continue

    def _scan_shared_dlls(self) -> None:
        self.current_section = "DLL partagées manquantes…"
        subkey = r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs"
        seen = set()
        for wflag in (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ | wflag) as key:
                    _, val_cnt, _ = winreg.QueryInfoKey(key)
                    for i in range(val_cnt):
                        if self._cancel.is_set():
                            return
                        try:
                            vname, vdata, _ = winreg.EnumValue(key, i)
                            self.keys_checked += 1
                            target = _extract_local_target(vname, is_path_only=True)
                            if target and _is_missing_local_file(target, wow64_flag=wflag):
                                dedup = (vname.lower(), wflag)
                                if dedup in seen:
                                    continue
                                seen.add(dedup)
                                self.issues.append(
                                    RegistryIssue(
                                        category="DLL partagée absente",
                                        icon="🧩",
                                        hive=winreg.HKEY_LOCAL_MACHINE,
                                        hive_name="HKEY_LOCAL_MACHINE",
                                        subkey=subkey,
                                        value_name=vname,
                                        value_data=str(vdata),
                                        reason=f"Fichier introuvable : {target}",
                                        risk="low",
                                        selected=True,
                                        wow64_flag=wflag,
                                    )
                                )
                        except OSError:
                            continue
            except OSError:
                continue

    def _scan_mru(self) -> None:
        self.current_section = "Historiques MRU (Exécuter / Explorateur)…"
        mru_keys = [
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU", "Historique Exécuter (Win+R)"),
            (r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths", "Chemins tapés Explorateur"),
        ]
        for subkey, cat_lbl in mru_keys:
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
                    _, val_cnt, _ = winreg.QueryInfoKey(key)
                    for i in range(val_cnt):
                        vname, vdata, _ = winreg.EnumValue(key, i)
                        self.keys_checked += 1
                        if vname == "MRUList":
                            continue
                        self.issues.append(
                            RegistryIssue(
                                category=cat_lbl,
                                icon="📜",
                                hive=winreg.HKEY_CURRENT_USER,
                                hive_name="HKEY_CURRENT_USER",
                                subkey=subkey,
                                value_name=vname,
                                value_data=str(vdata),
                                reason=f"Entrée historique : {vdata}",
                                risk="medium",
                                selected=False,
                            )
                        )
            except OSError:
                pass

    @staticmethod
    def clean_issues(
        issues: List[RegistryIssue],
        create_backup: bool = True,
        policy: Optional[ManagedPolicy] = None,
    ) -> Tuple[int, List[str], Optional[str]]:
        """Supprime les entrées sélectionnées après sauvegarde .reg automatique."""
        active_policy = policy or load_managed_policy()
        if active_policy.disable_registry_cleaning:
            raise PolicyConfigurationError("Le nettoyage du Registre est désactivé sur ce poste.")
        safe_issues: List[RegistryIssue] = []
        errors: List[str] = []
        for issue in issues:
            if not _is_allowed_registry_target(issue):
                errors.append(f"{issue.full_key_path} : cible hors du périmètre de nettoyage autorisé")
            elif _is_protected_registry_target(issue):
                errors.append(f"{issue.full_key_path} : Clé système protégée")
            else:
                safe_issues.append(issue)

        backup_path: Optional[str] = None
        if create_backup and safe_issues:
            try:
                backup_path = audited_operation(
                    "registry_backup",
                    get_backup_dir(),
                    lambda: export_reg_backup(safe_issues),
                    details=f"{len(safe_issues)} entrée(s)",
                )
            except (AuditLogError, OSError) as exc:
                errors.append(f"Sauvegarde .reg impossible (suppression annulée) : {exc}")
                return 0, errors, None

        cleaned = 0
        for issue in safe_issues:
            access = winreg.KEY_SET_VALUE | winreg.KEY_READ | issue.wow64_flag
            try:
                def delete_issue() -> None:
                    if issue.value_name is None:
                        _delete_key_tree(issue.hive, issue.subkey, issue.wow64_flag)
                    else:
                        with winreg.OpenKey(issue.hive, issue.subkey, 0, access) as key:
                            winreg.DeleteValue(key, issue.value_name)

                audited_operation(
                    "registry_delete",
                    issue.full_key_path,
                    delete_issue,
                    risk=issue.risk,
                    details=issue.reason,
                )
                cleaned += 1
            except AuditRecordAfterOperationError as exc:
                cleaned += 1
                errors.append(f"{issue.full_key_path} : entrée supprimée, journal incomplet ({exc})")
            except AuditLogError as exc:
                errors.append(f"{issue.full_key_path} : suppression annulée, audit indisponible ({exc})")
            except PermissionError:
                errors.append(f"{issue.full_key_path} : Droits administrateur requis")
            except OSError as exc:
                errors.append(f"{issue.full_key_path} : {exc}")

        return cleaned, errors, backup_path
