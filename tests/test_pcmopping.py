"""
Tests automatisés pour PCMopping (parseur .lnk, scanner, config, sécurité et interface).
"""

import os
import struct
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import AppConfig
from lnk_parser import is_broken_shortcut, resolve_lnk_target
from scanner import Scanner, human_size


def _make_minimal_lnk(target_path: str) -> bytes:
    """Construit un fichier .lnk minimal conforme MS-SHLLINK avec LinkInfo LocalBasePath."""
    header = bytearray(76)
    struct.pack_into("<I", header, 0, 76)
    header[4:20] = bytes.fromhex("0114020000000000c000000000000046")
    # HasLinkInfo (0x02) | IsUnicode (0x80)
    struct.pack_into("<I", header, 20, 0x82)

    local_bytes = target_path.encode("mbcs", errors="replace") + b"\x00"
    local_u = target_path.encode("utf-16-le") + b"\x00\x00"
    empty_c = b"\x00"
    empty_u = b"\x00\x00"

    li_hdr_size = 0x24
    vol_offset = li_hdr_size
    vol_bytes = struct.pack("<IIII", 16, 3, 0, 16) + b"\x00"
    # Align or place sequentially
    base_off = vol_offset + len(vol_bytes)
    suffix_off = base_off + len(local_bytes)
    base_off_u = suffix_off + len(empty_c)
    suffix_off_u = base_off_u + len(local_u)
    li_size = suffix_off_u + len(empty_u)

    li = struct.pack(
        "<IIIIIIIII",
        li_size,
        li_hdr_size,
        0x01,  # VolumeIDAndLocalBasePath
        vol_offset,
        base_off,
        0,
        suffix_off,
        base_off_u,
        suffix_off_u,
    )
    return bytes(header) + li + vol_bytes + local_bytes + empty_c + local_u + empty_u


class TestPCMopping(unittest.TestCase):
    def test_human_size(self):
        self.assertEqual(human_size(0), "0 o")
        self.assertEqual(human_size(512), "512 o")
        self.assertEqual(human_size(1536), "1.5 Ko")
        self.assertEqual(human_size(1024 * 1024), "1.0 Mo")

    def test_lnk_parser_broken_and_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            existing_target = os.path.join(tmp, "real_app.exe")
            with open(existing_target, "wb") as f:
                f.write(b"MZ")

            missing_target = os.path.join(tmp, "deleted_app.exe")

            valid_lnk = os.path.join(tmp, "valid.lnk")
            broken_lnk = os.path.join(tmp, "broken.lnk")
            with open(valid_lnk, "wb") as f:
                f.write(_make_minimal_lnk(existing_target))
            with open(broken_lnk, "wb") as f:
                f.write(_make_minimal_lnk(missing_target))

            t_valid, virt_valid = resolve_lnk_target(valid_lnk)
            self.assertFalse(virt_valid)
            self.assertEqual(os.path.normcase(t_valid), os.path.normcase(existing_target))
            self.assertFalse(is_broken_shortcut(valid_lnk)[0])

            broken, t_broken = is_broken_shortcut(broken_lnk)
            self.assertTrue(broken)
            self.assertEqual(os.path.normcase(t_broken), os.path.normcase(missing_target))

    def test_custom_scan_detects_all_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Temp file
            p_tmp = os.path.join(tmp, "junk.tmp")
            with open(p_tmp, "wb") as f:
                f.write(b"tempdata")

            # 2. Incomplete download
            p_cr = os.path.join(tmp, "movie.crdownload")
            with open(p_cr, "wb") as f:
                f.write(b"partial")

            # 3. Empty file (0 byte) + legitimate __init__.py (must NOT be flagged)
            p_empty = os.path.join(tmp, "ghost_empty.txt")
            open(p_empty, "wb").close()
            p_init = os.path.join(tmp, "__init__.py")
            open(p_init, "wb").close()

            # 4. Empty dir
            p_edir = os.path.join(tmp, "dossier_vide")
            os.makedirs(p_edir)

            # 5. Broken shortcut
            p_lnk = os.path.join(tmp, "dead.lnk")
            with open(p_lnk, "wb") as f:
                f.write(_make_minimal_lnk(os.path.join(tmp, "nope.exe")))

            # 6. Duplicate files (>= 1024 bytes)
            payload = b"ABCD1234" * 256
            p_dup1 = os.path.join(tmp, "orig.bin")
            p_dup2 = os.path.join(tmp, "copy.bin")
            with open(p_dup1, "wb") as f:
                f.write(payload)
            with open(p_dup2, "wb") as f:
                f.write(payload)
            os.utime(p_dup1, (time.time() - 100, time.time() - 100))

            # 7. Unused dormant file (> 200 days)
            p_old = os.path.join(tmp, "dormant.pdf")
            with open(p_old, "wb") as f:
                f.write(b"unique_pdf_content" * 80)
            old_ts = time.time() - (220 * 86400)
            os.utime(p_old, (old_ts, old_ts))

            # 8. Excluded folder (must NOT appear)
            excl_dir = os.path.join(tmp, "ne_pas_toucher")
            os.makedirs(excl_dir)
            with open(os.path.join(excl_dir, "keep.tmp"), "wb") as f:
                f.write(b"keep")

            cfg = AppConfig(
                unused_days=180,
                large_file_mb=500,
                detect_duplicates=True,
                detect_empty_dirs=True,
                excluded_paths=[excl_dir],
            )
            scanner = Scanner()
            scanner.start_scan(mode="custom", custom_paths=[tmp], config=cfg)
            scanner._thread.join(timeout=15)

            found_by_path = {os.path.normcase(it.path): it for it in scanner.results}
            self.assertIn(os.path.normcase(p_tmp), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_tmp)].category_id, "system_temp")

            self.assertIn(os.path.normcase(p_cr), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_cr)].category_id, "ghost_incomplete")

            self.assertIn(os.path.normcase(p_empty), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_empty)].category_id, "empty_files")
            self.assertNotIn(os.path.normcase(p_init), found_by_path)

            self.assertIn(os.path.normcase(p_edir), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_edir)].category_id, "empty_dirs")

            self.assertIn(os.path.normcase(p_lnk), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_lnk)].category_id, "ghost_shortcuts")

            self.assertIn(os.path.normcase(p_dup2), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_dup2)].category_id, "duplicate_files")
            self.assertNotIn(os.path.normcase(p_dup1), found_by_path)

            self.assertIn(os.path.normcase(p_old), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_old)].category_id, "unused_files")

            self.assertNotIn(os.path.normcase(os.path.join(excl_dir, "keep.tmp")), found_by_path)

    def test_gui_results_filter_and_deletion(self):
        from app import CleaningProgress, PCMoppingApp

        with tempfile.TemporaryDirectory() as tmp:
            f_del = os.path.join(tmp, "remove_me.tmp")
            f_keep = os.path.join(tmp, "keep_me.bak")
            with open(f_del, "wb") as f:
                f.write(b"12345")
            with open(f_keep, "wb") as f:
                f.write(b"67890")
            empty_sub = os.path.join(tmp, "empty_sub")
            os.makedirs(empty_sub)

            cfg = AppConfig(detect_empty_dirs=True, detect_duplicates=False)
            scanner = Scanner()
            scanner.start_scan(mode="custom", custom_paths=[tmp], config=cfg)
            scanner._thread.join(timeout=10)

            app = PCMoppingApp()
            app.withdraw()
            app.scanner = scanner
            app.show_page("results")
            results_page = app.content.winfo_children()[0]

            # Filtrer par nom
            results_page.search_var.set("remove_me")
            results_page._apply_filters()
            self.assertEqual(len(results_page.filtered_items), 1)
            self.assertEqual(results_page.filtered_items[0].filename, "remove_me.tmp")

            # Supprimer uniquement les fichiers cochés par défaut (low risk: remove_me.tmp)
            to_delete = [it for it in app.scanner.results if it.selected]
            self.assertTrue(any(it.path == f_del for it in to_delete))
            dlg = CleaningProgress(results_page, app, to_delete, use_trash=False)
            while not dlg._done:
                app.update()
                time.sleep(0.02)
            dlg._close()

            self.assertFalse(os.path.exists(f_del))
            self.assertTrue(os.path.exists(f_keep))
            app.destroy()


if __name__ == "__main__":
    unittest.main(verbosity=2)
