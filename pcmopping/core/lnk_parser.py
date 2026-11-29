"""
PCMopping - Parseur binaire pur Python pour raccourcis Windows (.lnk)
Implémentation conforme à [MS-SHLLINK] sans lancer de processus PowerShell/COM.
Permet d'identifier les raccourcis fantômes pointant vers des cibles locales supprimées,
tout en évitant de déclencher le téléchargement de placeholders cloud OneDrive et sans
signaler de faux positifs sur les emplacements protégés ou lecteurs amovibles.
"""

import ctypes
import errno
import os
import re
import struct
from typing import Optional, Tuple

_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:\\")
_LNK_HEADER_MAGIC = b"\x4c\x00\x00\x00"
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")

_FILE_ATTR_REPARSE_POINT = 0x0400
_FILE_ATTR_OFFLINE = 0x1000
_FILE_ATTR_RECALL_ON_OPEN = 0x00040000
_FILE_ATTR_RECALL_ON_DATA_ACCESS = 0x00400000
_SKIP_OPEN_ATTRS = (
    _FILE_ATTR_REPARSE_POINT
    | _FILE_ATTR_OFFLINE
    | _FILE_ATTR_RECALL_ON_OPEN
    | _FILE_ATTR_RECALL_ON_DATA_ACCESS
)

# ExtraData signatures [MS-SHLLINK]
_SIG_ENV_VAR_DATA_BLOCK = 0xA0000001
_SIG_DARWIN_DATA_BLOCK = 0xA0000006

# Windows GetDriveTypeW constants
_DRIVE_REMOVABLE = 2
_DRIVE_FIXED = 3
_DRIVE_REMOTE = 4
_DRIVE_CDROM = 5
_DRIVE_RAMDISK = 6


def _read_cstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end == -1:
        end = len(data)
    try:
        return data[offset:end].decode("mbcs", errors="replace")
    except Exception:
        return data[offset:end].decode("latin-1", errors="replace")


def _read_wstr(data: bytes, offset: int) -> str:
    if offset < 0 or offset + 2 > len(data):
        return ""
    pos = offset
    while pos + 1 < len(data):
        if data[pos] == 0 and data[pos + 1] == 0:
            break
        pos += 2
    try:
        return data[offset:pos].decode("utf-16-le", errors="replace")
    except Exception:
        return ""


def _is_fixed_or_ram_drive(drive_root: str) -> bool:
    """Vérifie si la lettre de lecteur correspond à un disque fixe local."""
    if os.name != "nt":
        return os.path.exists(drive_root)
    try:
        dtype = ctypes.windll.kernel32.GetDriveTypeW(drive_root)
        return dtype in (_DRIVE_FIXED, _DRIVE_RAMDISK)
    except Exception:
        return os.path.exists(drive_root)


def _normalize_local_candidate(raw_path: str) -> Tuple[Optional[str], bool]:
    """Normalise un chemin candidat extrait d'un .lnk ; rejette UNC et variables non résolues."""
    if not raw_path:
        return None, True
    expanded = os.path.expandvars(raw_path.strip())
    if not expanded or expanded.startswith("\\\\") or "%" in expanded:
        return None, True
    if _DRIVE_PATH_RE.match(expanded):
        return os.path.normpath(expanded), False
    return None, True


def resolve_lnk_target(lnk_path: str) -> Tuple[Optional[str], bool]:
    """Extrait le chemin cible d'un fichier .lnk (target_path, is_network_or_virtual)."""
    try:
        st = os.lstat(lnk_path)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & _SKIP_OPEN_ATTRS:
            return None, True
        size = st.st_size
        if size < 76 or size > 2 * 1024 * 1024:
            return None, True
        with open(lnk_path, "rb") as f:
            data = f.read()
    except OSError:
        return None, True

    if len(data) < 76 or data[:4] != _LNK_HEADER_MAGIC or data[4:20] != _LNK_CLSID:
        return None, True

    link_flags = struct.unpack_from("<I", data, 20)[0]
    has_id_list = bool(link_flags & 0x01)
    has_link_info = bool(link_flags & 0x02)
    has_name = bool(link_flags & 0x04)
    has_rel_path = bool(link_flags & 0x08)
    has_working_dir = bool(link_flags & 0x10)
    has_arguments = bool(link_flags & 0x20)
    has_icon_location = bool(link_flags & 0x40)
    is_unicode = bool(link_flags & 0x80)
    force_no_link_info = bool(link_flags & 0x100)

    offset = 76

    if has_id_list:
        if offset + 2 > len(data):
            return None, True
        idlist_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + idlist_size

    local_target: Optional[str] = None
    is_non_local = False

    if has_link_info and not force_no_link_info and offset + 12 <= len(data):
        li_start = offset
        li_size, li_hdr_size, li_flags = struct.unpack_from("<III", data, li_start)
        if li_size >= 12 and li_start + li_size <= len(data):
            has_local = bool(li_flags & 0x01)
            has_net = bool(li_flags & 0x02)
            if has_net and not has_local:
                is_non_local = True

            # Vérifier DriveType dans VolumeID si présent (rejeter USB, réseau, CD-ROM)
            if has_local and li_hdr_size >= 0x10 and li_start + 0x10 <= len(data):
                vol_id_off = struct.unpack_from("<I", data, li_start + 0x0C)[0]
                if vol_id_off and li_start + vol_id_off + 8 <= li_start + li_size:
                    drive_type = struct.unpack_from("<I", data, li_start + vol_id_off + 4)[0]
                    if drive_type in (_DRIVE_REMOVABLE, _DRIVE_REMOTE, _DRIVE_CDROM):
                        is_non_local = True

            if has_local and not is_non_local and li_hdr_size >= 0x1C and li_start + 0x1C <= len(data):
                base_off = struct.unpack_from("<I", data, li_start + 0x10)[0]
                suffix_off = struct.unpack_from("<I", data, li_start + 0x18)[0]

                base_path = ""
                suffix = ""
                if li_hdr_size >= 0x24 and li_start + 0x24 <= len(data):
                    base_off_u = struct.unpack_from("<I", data, li_start + 0x1C)[0]
                    suffix_off_u = struct.unpack_from("<I", data, li_start + 0x20)[0]
                    if base_off_u:
                        base_path = _read_wstr(data, li_start + base_off_u)
                    if suffix_off_u:
                        suffix = _read_wstr(data, li_start + suffix_off_u)

                if not base_path and base_off:
                    base_path = _read_cstr(data, li_start + base_off)
                if not suffix and suffix_off:
                    suffix = _read_cstr(data, li_start + suffix_off)

                if base_path:
                    clean_suffix = suffix.lstrip("\\/") if suffix else ""
                    local_target = os.path.join(base_path, clean_suffix) if clean_suffix else base_path

            offset = li_start + li_size

    def _skip_string_data(cur: int) -> Tuple[str, int]:
        if cur + 2 > len(data):
            return "", len(data)
        char_count = struct.unpack_from("<H", data, cur)[0]
        cur += 2
        byte_len = char_count * (2 if is_unicode else 1)
        if cur + byte_len > len(data):
            return "", len(data)
        raw = data[cur : cur + byte_len]
        cur += byte_len
        try:
            text = raw.decode("utf-16-le" if is_unicode else "mbcs", errors="replace")
        except Exception:
            text = ""
        return text, cur

    rel_candidate: Optional[str] = None
    if has_name:
        _, offset = _skip_string_data(offset)
    if has_rel_path:
        rel_path, offset = _skip_string_data(offset)
        if rel_path:
            expanded_rel = os.path.expandvars(rel_path.strip())
            if expanded_rel and not expanded_rel.startswith("\\\\") and "%" not in expanded_rel:
                if _DRIVE_PATH_RE.match(expanded_rel):
                    rel_candidate = os.path.normpath(expanded_rel)
                else:
                    resolved = os.path.normpath(os.path.join(os.path.dirname(lnk_path), expanded_rel))
                    if _DRIVE_PATH_RE.match(resolved):
                        rel_candidate = resolved
    if has_working_dir:
        _, offset = _skip_string_data(offset)
    if has_arguments:
        _, offset = _skip_string_data(offset)
    if has_icon_location:
        _, offset = _skip_string_data(offset)

    # ExtraData blocks : détecter MSI DarwinDataBlock et EnvironmentVariableDataBlock
    env_candidate: Optional[str] = None
    is_darwin = False
    while offset + 8 <= len(data):
        blk_size, blk_sig = struct.unpack_from("<II", data, offset)
        if blk_size < 4 or offset + blk_size > len(data):
            break
        if blk_sig == _SIG_DARWIN_DATA_BLOCK:
            is_darwin = True
        elif blk_sig == _SIG_ENV_VAR_DATA_BLOCK and blk_size >= 788:
            target_u = _read_wstr(data, offset + 268)
            target_a = _read_cstr(data, offset + 8) if not target_u else ""
            raw_env = target_u or target_a
            norm_env, is_virt = _normalize_local_candidate(raw_env)
            if not is_virt and norm_env:
                env_candidate = norm_env
        offset += blk_size

    if is_non_local or is_darwin:
        return None, True

    if local_target:
        return _normalize_local_candidate(local_target)

    if env_candidate:
        return env_candidate, False

    if rel_candidate:
        return rel_candidate, False

    return None, True


def is_broken_shortcut(lnk_path: str) -> Tuple[bool, Optional[str]]:
    """Vérifie si un raccourci .lnk pointe vers une cible locale manquante."""
    target, is_virtual = resolve_lnk_target(lnk_path)
    if is_virtual or not target:
        return False, None

    drive, _ = os.path.splitdrive(target)
    if not drive:
        return False, target
    drive_root = drive + "\\"
    if not _is_fixed_or_ram_drive(drive_root):
        return False, target

    lower_target = target.lower()
    if "\\windows\\installer\\{" in lower_target or "\\windowsapps\\" in lower_target:
        return False, target

    try:
        os.stat(_wow64_native_path(target))
        return False, target
    except (FileNotFoundError, NotADirectoryError):
        return True, target
    except PermissionError:
        # Accès refusé (ACL / WindowsApps / sandbox) : ne jamais considérer comme cassé
        return False, target
    except OSError as exc:
        # winerror 21 (ERROR_NOT_READY) = disque BitLocker verrouillé, en veille ou lecteur vide :
        # la cible existe peut-être, le raccourci n'est donc PAS fantôme.
        if getattr(exc, "winerror", None) in (2, 3) or exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return True, target
        return False, target


def _wow64_native_path(path: str) -> str:
    """Contourne la redirection WOW64 : un Python 32 bits voit SysWOW64 à la place de System32."""
    if os.name != "nt" or struct.calcsize("P") != 4:
        return path
    windir = os.environ.get("WINDIR", "C:\\Windows")
    sys32 = os.path.join(windir, "System32")
    sysnative = os.path.join(windir, "Sysnative")
    if os.path.normcase(path).startswith(os.path.normcase(sys32) + "\\") and os.path.isdir(sysnative):
        return sysnative + path[len(sys32):]
    return path
