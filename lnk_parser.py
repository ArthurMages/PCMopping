"""
PCMopping - Parseur binaire pur Python pour raccourcis Windows (.lnk)
Implémentation rapide conforme à [MS-SHLLINK] sans lancer de processus PowerShell/COM.
Permet d'identifier les raccourcis fantômes pointant vers des cibles supprimées.
"""

import os
import re
import struct
from typing import Optional, Tuple

_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:\\")
_LNK_HEADER_MAGIC = b"\x4c\x00\x00\x00"
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")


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


def resolve_lnk_target(lnk_path: str) -> Tuple[Optional[str], bool]:
    """
    Extrait le chemin cible d'un fichier .lnk.

    Retourne (target_path, is_network_or_virtual):
    - target_path : chemin local résolu si disponible, sinon None.
    - is_network_or_virtual : True si le raccourci pointe vers le réseau (UNC)
      ou un objet virtuel Shell (hors disque local).
    """
    try:
        size = os.path.getsize(lnk_path)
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
    is_unicode = bool(link_flags & 0x80)

    offset = 76

    # 1. LinkTargetIDList
    if has_id_list:
        if offset + 2 > len(data):
            return None, True
        idlist_size = struct.unpack_from("<H", data, offset)[0]
        offset += 2 + idlist_size

    local_target: Optional[str] = None
    is_network = False

    # 2. LinkInfo
    if has_link_info and offset + 12 <= len(data):
        li_start = offset
        li_size, li_hdr_size, li_flags = struct.unpack_from("<III", data, li_start)
        if li_size >= 12 and li_start + li_size <= len(data):
            has_local = bool(li_flags & 0x01)
            has_net = bool(li_flags & 0x02)
            if has_net and not has_local:
                is_network = True

            if has_local and li_hdr_size >= 0x1C and li_start + 0x1C <= len(data):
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
                    combined = os.path.join(base_path, suffix) if suffix else base_path
                    local_target = combined

            offset = li_start + li_size

    if is_network:
        return None, True

    if local_target:
        expanded = os.path.expandvars(local_target)
        if expanded.startswith("\\\\"):
            return None, True
        if _DRIVE_PATH_RE.match(expanded):
            return os.path.normpath(expanded), False
        return None, True

    # 3. Fallback via StringData -> RelativePath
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

    if has_name:
        _, offset = _skip_string_data(offset)
    if has_rel_path:
        rel_path, offset = _skip_string_data(offset)
        if rel_path:
            expanded = os.path.expandvars(rel_path)
            if expanded.startswith("\\\\"):
                return None, True
            if _DRIVE_PATH_RE.match(expanded):
                return os.path.normpath(expanded), False
            resolved = os.path.normpath(os.path.join(os.path.dirname(lnk_path), expanded))
            if _DRIVE_PATH_RE.match(resolved):
                return resolved, False

    if has_working_dir:
        _, offset = _skip_string_data(offset)

    return None, True


def is_broken_shortcut(lnk_path: str) -> Tuple[bool, Optional[str]]:
    """
    Vérifie si un raccourci .lnk pointe vers une cible locale manquante.
    Retourne (is_broken, target_path).
    Ignore les lecteurs amovibles non montés (ex: clé USB débranchée -> seulement si la racine du lecteur existe).
    """
    target, is_virtual = resolve_lnk_target(lnk_path)
    if is_virtual or not target:
        return False, None

    drive, _ = os.path.splitdrive(target)
    if not drive or not os.path.exists(drive + "\\"):
        # Lecteur débranché (ex: USB) -> ne pas considérer comme cassé par prudence
        return False, target

    # Ignorer les cibles MSI / Windows Installer virtuelles
    lower = target.lower()
    if "\\windows\\installer\\{" in lower:
        return False, target

    try:
        exists = os.path.exists(target)
    except OSError:
        return False, target

    return (not exists), target
