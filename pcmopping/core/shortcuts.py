"""
PCMopping - Générateur pur Python de raccourcis Windows (.lnk) conforme [MS-SHLLINK].
Permet de créer des raccourcis Bureau et Menu Démarrer sans lancer PowerShell ni WScript.
"""

from __future__ import annotations

import os
import struct

_LNK_HEADER_SIZE = 76
_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")

# LinkFlags [MS-SHLLINK 2.1.1]
_HAS_LINK_INFO = 0x00000002
_HAS_NAME = 0x00000004
_HAS_RELATIVE_PATH = 0x00000008
_HAS_WORKING_DIR = 0x00000010
_HAS_ARGUMENTS = 0x00000020
_HAS_ICON_LOCATION = 0x00000040
_IS_UNICODE = 0x00000080

# FileAttributes
_FILE_ATTRIBUTE_ARCHIVE = 0x00000020

# SW_SHOWNORMAL
_SW_SHOWNORMAL = 1


def _pack_string_data_utf16(text: str) -> bytes:
    encoded = text.encode("utf-16-le")
    return struct.pack("<H", len(text)) + encoded


def create_shortcut(
    lnk_path: str,
    target_path: str,
    *,
    arguments: str = "",
    working_dir: str = "",
    description: str = "",
    icon_location: str = "",
    icon_index: int = 0,
) -> None:
    """Crée un raccourci Windows .lnk valide sans processus externe."""
    norm_target = os.path.abspath(os.path.normpath(target_path))
    norm_work = os.path.abspath(os.path.normpath(working_dir or os.path.dirname(norm_target)))
    norm_icon = os.path.abspath(os.path.normpath(icon_location or norm_target))

    parent = os.path.dirname(os.path.abspath(lnk_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    flags = _HAS_LINK_INFO | _HAS_WORKING_DIR | _HAS_ICON_LOCATION | _IS_UNICODE
    if description:
        flags |= _HAS_NAME
    if arguments:
        flags |= _HAS_ARGUMENTS

    rel_path = ""
    try:
        rel_path = os.path.relpath(norm_target, parent)
        if rel_path and not rel_path.startswith("\\\\"):
            flags |= _HAS_RELATIVE_PATH
    except ValueError:
        rel_path = ""

    header = bytearray(_LNK_HEADER_SIZE)
    struct.pack_into("<I", header, 0, _LNK_HEADER_SIZE)
    header[4:20] = _LNK_CLSID
    struct.pack_into("<I", header, 20, flags)
    struct.pack_into("<I", header, 24, _FILE_ATTRIBUTE_ARCHIVE)
    struct.pack_into("<I", header, 60, _SW_SHOWNORMAL)
    struct.pack_into("<i", header, 56, int(icon_index))

    # LinkInfo (VolumeID + LocalBasePath ANSI & Unicode)
    local_a = norm_target.encode("mbcs", errors="replace") + b"\x00"
    local_u = norm_target.encode("utf-16-le") + b"\x00\x00"
    empty_a = b"\x00"
    empty_u = b"\x00\x00"

    li_hdr_size = 0x24
    vol_offset = li_hdr_size
    vol_bytes = struct.pack("<IIII", 17, 3, 0, 16) + b"\x00"
    base_off_a = vol_offset + len(vol_bytes)
    suffix_off_a = base_off_a + len(local_a)
    base_off_u = suffix_off_a + len(empty_a)
    suffix_off_u = base_off_u + len(local_u)
    li_size = suffix_off_u + len(empty_u)

    link_info = struct.pack(
        "<IIIIIIIII",
        li_size,
        li_hdr_size,
        0x00000001,  # VolumeIDAndLocalBasePath
        vol_offset,
        base_off_a,
        0,
        suffix_off_a,
        base_off_u,
        suffix_off_u,
    ) + vol_bytes + local_a + empty_a + local_u + empty_u

    # StringData (ordre strict [MS-SHLLINK]: Name, RelativePath, WorkingDir, Arguments, IconLocation)
    chunks = [bytes(header), link_info]
    if description:
        chunks.append(_pack_string_data_utf16(description))
    if flags & _HAS_RELATIVE_PATH:
        chunks.append(_pack_string_data_utf16(rel_path))
    chunks.append(_pack_string_data_utf16(norm_work))
    if arguments:
        chunks.append(_pack_string_data_utf16(arguments))
    chunks.append(_pack_string_data_utf16(norm_icon))

    # ExtraData TerminalBlock (4 zero bytes)
    chunks.append(b"\x00\x00\x00\x00")

    with open(lnk_path, "wb") as stream:
        stream.write(b"".join(chunks))
