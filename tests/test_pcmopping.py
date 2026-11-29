"""
Suite de tests automatisés pour PCMopping :
  - Utilitaires & parseur binaire .lnk
  - Scanner multi-catégories, exclusions, doublons SHA-256
  - Analyseur d'espace disque (y compris exactitude du Top 200)
  - Nettoyeur de Registre (détection fichiers absents & formatage)
  - Broyeur sécurisé, effacement espace libre, specs système & énumérations
  - Mode CLI --auto-clean sur répertoire temporaire isolé
  - Thème monochrome Sombre / Clair & Interface graphique (9 pages + 6 onglets Outils)
"""

import gc
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from datetime import datetime, timedelta
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pcmopping
from main import _run_auto_clean
from pcmopping.core.ai_advisor import advise_file
from pcmopping.core.audit import AuditLogError, read_recent_audit_events
from pcmopping.core.cleanup import clean_detected_item
from pcmopping.core.config import AppConfig
from pcmopping.core.disk_analyzer import DiskAnalyzer
from pcmopping.core.enterprise_policy import ManagedPolicy, PolicyConfigurationError
from pcmopping.core.installer_ops import (
    APP_EXE_NAME,
    extract_payload_zip,
    install_pcmopping,
    uninstall_pcmopping,
    validate_install_dir,
)
from pcmopping.core.lnk_parser import is_broken_shortcut, resolve_lnk_target
from pcmopping.core.quarantine import (
    QuarantineError,
    expire_quarantined_items,
    list_quarantined_items,
    purge_quarantined_item,
    restore_quarantined_item,
)
from pcmopping.core.registry_cleaner import _extract_local_target, _format_reg_value
from pcmopping.core.scanner import CATEGORIES, DetectedFile, Scanner, human_size
from pcmopping.core.shortcuts import create_shortcut
from pcmopping.core.system_tools import (
    _resolve_root_entrypoint,
    get_browser_extensions,
    get_installed_programs,
    get_running_processes,
    get_scheduled_task_status,
    get_scheduled_tasks_list,
    get_startup_items,
    get_system_specs,
    parse_uninstall_command,
    set_scheduled_task_enabled,
    shred_path,
    wipe_free_space,
)


def _collect_tk_garbage_on_main_thread(timeout: float = 30.0) -> None:
    """Attend la fin des threads d'arrière-plan de l'UI puis libère les widgets Tk ici.

    Tkinter interdit de détruire une variable Tk hors du thread principal : si un thread de
    travail se termine après le test, le ramasse-miettes pourrait s'exécuter dans ce thread.
    """
    import threading

    deadline = time.monotonic() + timeout
    for thread in threading.enumerate():
        if thread is not threading.main_thread() and thread.daemon:
            thread.join(max(0.0, deadline - time.monotonic()))
    gc.collect()


def _age_file(path: str, days: float = 30) -> str:
    """Vieillit un fichier (dates de modification ET de création).

    Le scanner ignore volontairement les fichiers récents ; sous Windows il tient aussi
    compte de la date de création, qu'os.utime ne modifie pas.
    """
    ts = time.time() - days * 86400
    os.utime(path, (ts, ts))
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.SetFileTime.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel32.CreateFileW(
            path,
            0x100,  # FILE_WRITE_ATTRIBUTES
            0x7,  # FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            None,
            3,  # OPEN_EXISTING
            0x02000000,  # FILE_FLAG_BACKUP_SEMANTICS (dossiers)
            None,
        )
        if handle in (None, wintypes.HANDLE(-1).value):
            raise OSError(ctypes.get_last_error(), "CreateFileW", path)
        try:
            filetime = ctypes.c_ulonglong(int((ts + 11644473600) * 10_000_000))
            if not kernel32.SetFileTime(handle, ctypes.byref(filetime), None, None):
                raise OSError(ctypes.get_last_error(), "SetFileTime", path)
        finally:
            kernel32.CloseHandle(handle)
    return path


def _make_minimal_lnk(target_path: str) -> bytes:
    header = bytearray(76)
    struct.pack_into("<I", header, 0, 76)
    header[4:20] = bytes.fromhex("0114020000000000c000000000000046")
    struct.pack_into("<I", header, 20, 0x82)

    local_bytes = target_path.encode("mbcs", errors="replace") + b"\x00"
    local_u = target_path.encode("utf-16-le") + b"\x00\x00"
    empty_c = b"\x00"
    empty_u = b"\x00\x00"

    li_hdr_size = 0x24
    vol_offset = li_hdr_size
    vol_bytes = struct.pack("<IIII", 16, 3, 0, 16) + b"\x00"
    base_off = vol_offset + len(vol_bytes)
    suffix_off = base_off + len(local_bytes)
    base_off_u = suffix_off + len(empty_c)
    suffix_off_u = base_off_u + len(local_u)
    li_size = suffix_off_u + len(empty_u)

    li = struct.pack(
        "<IIIIIIIII",
        li_size,
        li_hdr_size,
        0x01,
        vol_offset,
        base_off,
        0,
        suffix_off,
        base_off_u,
        suffix_off_u,
    )
    return bytes(header) + li + vol_bytes + local_bytes + empty_c + local_u + empty_u


class TestPCMopping(unittest.TestCase):
    def _make_detected_file(
        self,
        path: str,
        category_id: str,
        *,
        risk: str = "low",
        modified: float = 1_700_000_000,
        selected: bool = False,
    ):
        return DetectedFile(
            path=path,
            size=4096,
            category_id=category_id,
            category_name=category_id,
            category_icon="",
            modified=modified,
            accessed=modified,
            created=modified,
            risk=risk,
            reason="Détection de test",
            selected=selected,
        )

    def test_local_file_advice_is_cautious_and_does_not_change_selection(self):
        now = 1_800_000_000
        ghost = self._make_detected_file("C:\\Temp\\broken.lnk", "ghost_shortcuts")
        document = self._make_detected_file(
            "C:\\Users\\Alice\\Documents\\rapport.docx",
            "backup_files",
            risk="medium",
        )
        large_file = self._make_detected_file(
            "C:\\Users\\Alice\\Downloads\\archive.zip",
            "large_files",
            risk="high",
        )
        stale_cache = self._make_detected_file(
            "C:\\Temp\\cache.tmp",
            "system_temp",
            modified=now - 10 * 86_400,
        )

        ghost_advice = advise_file(ghost, now=now)
        self.assertEqual(ghost_advice.verdict, "À supprimer (sûr)")
        self.assertEqual(ghost.selected, False)
        self.assertEqual(advise_file(document, now=now).verdict, "Important — Conserver")
        self.assertEqual(advise_file(large_file, now=now).verdict, "À vérifier")
        self.assertEqual(advise_file(stale_cache, now=now).verdict, "Probablement inutile")
        self.assertTrue(all(0 <= advise_file(item, now=now).confidence <= 100 for item in (ghost, document, large_file, stale_cache)))

    def _scan_custom(self, root: str, **cfg_kwargs):
        cfg = AppConfig(**{"large_file_mb": 500, "detect_duplicates": True, "detect_empty_dirs": True, **cfg_kwargs})
        cfg.save = lambda: None
        scanner = Scanner()
        scanner.start_scan(mode="custom", custom_paths=[root], config=cfg)
        scanner._thread.join(timeout=20)
        return scanner, {os.path.normcase(it.path): it for it in scanner.results}

    def test_recent_temp_and_paused_downloads_are_never_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            fresh_tmp = os.path.join(tmp, "installer_extract.tmp")
            paused = os.path.join(tmp, "film.part")
            fresh_empty = os.path.join(tmp, "en_cours.txt")
            old_tmp = os.path.join(tmp, "vieux.tmp")
            for path, data in ((fresh_tmp, b"x"), (paused, b"y"), (fresh_empty, b""), (old_tmp, b"z")):
                with open(path, "wb") as f:
                    f.write(data)
            _age_file(paused, days=3)  # en pause depuis 3 jours : peut encore être repris
            _age_file(old_tmp)
            _, found = self._scan_custom(tmp)
            for keep in (fresh_tmp, paused, fresh_empty):
                self.assertNotIn(os.path.normcase(keep), found, keep)
            self.assertEqual(found[os.path.normcase(old_tmp)].category_id, "system_temp")

    def test_important_files_are_never_flagged_as_junk(self):
        with tempfile.TemporaryDirectory() as tmp:
            game = os.path.join(tmp, "My Games", "RPG")
            os.makedirs(game)
            paths = {
                "save": os.path.join(game, "slot1.sav"),
                "save2": os.path.join(game, "auto.save"),
                "lone_bak": os.path.join(tmp, "comptabilite.bak"),
                "key": os.path.join(tmp, "server.key"),
                "wallet": os.path.join(tmp, "wallet.dat"),
                "env": os.path.join(tmp, ".env.local"),
                "marker": os.path.join(tmp, "app.lock"),
                "big_office_lock": os.path.join(tmp, "~$notes.txt"),
            }
            for name, path in paths.items():
                with open(path, "wb") as f:
                    f.write(b"" if name == "marker" else (b"D" * 9000 if name == "big_office_lock" else b"data"))
                _age_file(path, days=400)
            scanner, found = self._scan_custom(tmp, unused_days=10_000)
            for name, path in paths.items():
                self.assertNotIn(os.path.normcase(path), found, name)

    def test_backup_only_flagged_when_original_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            original = os.path.join(tmp, "rapport.docx")
            residual = os.path.join(tmp, "rapport.docx.bak")
            lone = os.path.join(tmp, "base.bak")
            for path in (original, residual, lone):
                with open(path, "wb") as f:
                    f.write(b"contenu")
            _, found = self._scan_custom(tmp)
            self.assertEqual(found[os.path.normcase(residual)].category_id, "backup_files")
            self.assertNotIn(os.path.normcase(lone), found)

    def test_projects_and_app_folders_are_left_intact(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "mon_projet")
            os.makedirs(os.path.join(repo, ".git"))
            os.makedirs(os.path.join(repo, "uploads"))
            os.makedirs(os.path.join(repo, "__pycache__"))
            with open(os.path.join(repo, "pyproject.toml"), "w", encoding="utf-8") as f:
                f.write("[project]\n")
            empty_src = os.path.join(repo, "placeholder.txt")
            fixture = os.path.join(repo, "fixture.log")
            pyc = os.path.join(repo, "__pycache__", "mod.cpython-312.pyc")
            app = os.path.join(tmp, "AppPortable")
            os.makedirs(app)
            app_files = [os.path.join(app, n) for n in ("tool.exe", "settings.ini", "run.log")]
            for path, data in [(empty_src, b""), (fixture, b"log"), (pyc, b"pyc")] + [(p, b"" if p.endswith(".ini") else b"MZ") for p in app_files]:
                with open(path, "wb") as f:
                    f.write(data)
                _age_file(path)
            _age_file(os.path.join(repo, "uploads"))
            _, found = self._scan_custom(tmp)
            for keep in [empty_src, fixture, os.path.join(repo, "uploads")] + app_files:
                self.assertNotIn(os.path.normcase(keep), found, keep)
            self.assertEqual(found[os.path.normcase(pyc)].category_id, "package_cache")

    def test_personal_folder_items_are_not_preselected(self):
        with tempfile.TemporaryDirectory() as tmp:
            docs = os.path.join(tmp, "Documents")
            os.makedirs(docs)
            note = os.path.join(docs, "brouillon.txt")
            open(note, "wb").close()
            _age_file(note)
            _, found = self._scan_custom(docs)
            self.assertEqual(found[os.path.normcase(note)].category_id, "empty_files")
            self.assertFalse(found[os.path.normcase(note)].selected)

    def test_duplicate_is_kept_when_it_would_be_the_last_copy(self):
        from pcmopping.core.cleanup import CleanupError, protect_last_copies

        with tempfile.TemporaryDirectory() as tmp:
            orig = os.path.join(tmp, "a.bin")
            copy = os.path.join(tmp, "b.bin")
            for path in (orig, copy):
                with open(path, "wb") as f:
                    f.write(b"Q" * 4096)
            dup = self._make_detected_file(copy, "duplicate_files", risk="medium", selected=True)
            dup.extra = orig
            other = self._make_detected_file(orig, "unused_files", risk="medium", selected=True)
            kept, skipped = protect_last_copies([dup, other])
            self.assertEqual([it.path for it in kept], [orig])
            self.assertEqual(len(skipped), 1)
            self.assertEqual(protect_last_copies([dup])[0], [dup])

            os.remove(orig)
            with self.assertRaises(CleanupError):
                clean_detected_item(dup, "permanent", ManagedPolicy(), retention_days=30)
            self.assertTrue(os.path.exists(copy))

    def test_not_ready_drive_shortcut_is_not_broken(self):
        with tempfile.TemporaryDirectory() as tmp:
            lnk = os.path.join(tmp, "nas.lnk")
            target = os.path.join(tmp, "cible.exe")
            with open(lnk, "wb") as f:
                f.write(_make_minimal_lnk(target))
            not_ready = OSError(21, "device not ready")
            not_ready.winerror = 21
            with patch("pcmopping.core.lnk_parser.os.stat", side_effect=not_ready):
                self.assertFalse(is_broken_shortcut(lnk)[0])

    def test_human_size(self):
        self.assertEqual(human_size(0), "0 o")
        self.assertEqual(human_size(512), "512 o")
        self.assertEqual(human_size(1536), "1.5 Ko")
        self.assertEqual(human_size(1024 * 1024), "1.0 Mo")

    def test_categories_count_and_safety(self):
        self.assertGreaterEqual(len(CATEGORIES), 27)
        by_id = {c.id: c for c in CATEGORIES}
        for risky_id in ("unused_files", "large_files", "app_remnants", "duplicate_files", "backup_files", "browser_history", "browser_cookies", "browser_sessions", "windows_old"):
            self.assertIn(risky_id, by_id)
            self.assertFalse(by_id[risky_id].default_selected)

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

    def test_custom_scan_all_detectors(self):
        with tempfile.TemporaryDirectory() as tmp:
            p_tmp = os.path.join(tmp, "junk.tmp")
            with open(p_tmp, "wb") as f:
                f.write(b"tempdata")

            p_cr = os.path.join(tmp, "movie.crdownload")
            with open(p_cr, "wb") as f:
                f.write(b"partial")

            p_empty = os.path.join(tmp, "ghost_empty.txt")
            open(p_empty, "wb").close()
            for junk in (p_tmp, p_cr, p_empty):
                _age_file(junk)
            p_init = os.path.join(tmp, "__init__.py")
            open(p_init, "wb").close()

            p_edir = os.path.join(tmp, "dossier_vide")
            os.makedirs(p_edir)
            _age_file(p_edir)

            p_lnk = os.path.join(tmp, "dead.lnk")
            with open(p_lnk, "wb") as f:
                f.write(_make_minimal_lnk(os.path.join(tmp, "nope.exe")))

            payload = b"ABCD1234" * 256
            p_dup1 = os.path.join(tmp, "orig.bin")
            p_dup2 = os.path.join(tmp, "copy.bin")
            with open(p_dup1, "wb") as f:
                f.write(payload)
            with open(p_dup2, "wb") as f:
                f.write(payload)
            os.utime(p_dup1, (time.time() - 100, time.time() - 100))

            p_old = os.path.join(tmp, "dormant.pdf")
            with open(p_old, "wb") as f:
                f.write(b"unique_pdf_content" * 80)
            old_ts = time.time() - (220 * 86400)
            os.utime(p_old, (old_ts, old_ts))

            excl_dir = os.path.join(tmp, "ne_pas_toucher")
            os.makedirs(excl_dir)
            with open(os.path.join(excl_dir, "keep.tmp"), "wb") as f:
                f.write(b"keep")

            cfg = AppConfig(unused_days=180, large_file_mb=500, detect_duplicates=True, detect_empty_dirs=True, excluded_paths=[excl_dir])
            scanner = Scanner()
            scanner.start_scan(mode="custom", custom_paths=[tmp], config=cfg)
            scanner._thread.join(timeout=15)

            found_by_path = {os.path.normcase(it.path): it for it in scanner.results}
            self.assertEqual(found_by_path[os.path.normcase(p_tmp)].category_id, "system_temp")
            self.assertEqual(found_by_path[os.path.normcase(p_cr)].category_id, "ghost_incomplete")
            self.assertEqual(found_by_path[os.path.normcase(p_empty)].category_id, "empty_files")
            self.assertNotIn(os.path.normcase(p_init), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_edir)].category_id, "empty_dirs")
            self.assertEqual(found_by_path[os.path.normcase(p_lnk)].category_id, "ghost_shortcuts")
            self.assertEqual(found_by_path[os.path.normcase(p_dup2)].category_id, "duplicate_files")
            self.assertNotIn(os.path.normcase(p_dup1), found_by_path)
            self.assertEqual(found_by_path[os.path.normcase(p_old)].category_id, "unused_files")
            self.assertNotIn(os.path.normcase(os.path.join(excl_dir, "keep.tmp")), found_by_path)

    def test_disk_analyzer(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub = os.path.join(tmp, "videos")
            os.makedirs(sub)
            with open(os.path.join(sub, "clip.mp4"), "wb") as f:
                f.write(b"0" * 4096)
            with open(os.path.join(tmp, "note.txt"), "wb") as f:
                f.write(b"A" * 512)

            da = DiskAnalyzer()
            da.start(tmp)
            da._thread.join(timeout=10)
            self.assertEqual(da.total_files, 2)
            self.assertEqual(da.total_size, 4608)
            self.assertEqual(da.type_sizes["video"], 4096)
            self.assertEqual(da.type_sizes["docs"], 512)
            self.assertEqual(da.top_files[0].size, 4096)

    def test_registry_helpers_and_system_tools(self):
        self.assertEqual(
            _extract_local_target('"C:\\Program Files\\Demo\\app.exe" /uninstall'),
            os.path.normpath("C:\\Program Files\\Demo\\app.exe"),
        )
        self.assertIn("dword:00000001", _format_reg_value("Enabled", 1, 4))

        with tempfile.TemporaryDirectory() as tmp:
            secret_file = os.path.join(tmp, "sample.txt")
            with open(secret_file, "wb") as f:
                f.write(b"CONFIDENTIAL_DATA" * 100)
            deleted, freed, errs = shred_path(secret_file, passes=2)
            self.assertEqual(deleted, 1)
            self.assertEqual(errs, [])
            self.assertGreater(freed, 0)
            self.assertFalse(os.path.exists(secret_file))

            # Effacement espace libre borné sur dossier temporaire
            written, msg = wipe_free_space(tmp, max_bytes=32768)
            self.assertGreaterEqual(written, 0)
            self.assertIsInstance(msg, str)

        self.assertEqual(pcmopping.__version__, "1.1.5")
        self.assertEqual(pcmopping.__app_name__, "PCMopping")
        root_main = _resolve_root_entrypoint()
        self.assertIsNotNone(root_main)
        self.assertTrue(os.path.isfile(root_main))

        specs = get_system_specs()
        self.assertIsInstance(specs, dict)
        self.assertIn("os_name", specs)
        self.assertIn("cpu_model", specs)
        self.assertIn("ram_total_bytes", specs)

        self.assertIsInstance(get_startup_items(), list)
        self.assertIsInstance(get_installed_programs(), list)
        self.assertIsInstance(get_running_processes(10), list)
        self.assertIsInstance(get_browser_extensions(), list)
        self.assertIsInstance(get_scheduled_tasks_list(include_microsoft=False), list)
        self.assertIsInstance(get_scheduled_task_status(), bool)

    def test_quarantine_restores_content_and_audits_the_operation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
            source = os.path.join(tmp, "cache.tmp")
            with open(source, "wb") as stream:
                stream.write(b"temporary content")
            detected = self._make_detected_file(source, "system_temp")

            result = clean_detected_item(
                detected,
                "quarantine",
                ManagedPolicy(),
                retention_days=90,
            )

            self.assertFalse(os.path.exists(source))
            self.assertIsNotNone(result.quarantined_item)
            self.assertTrue(os.path.isfile(result.quarantined_item.payload_path))
            self.assertEqual(result.bytes_freed, 0)
            self.assertEqual(len(list_quarantined_items()), 1)

            restored_path = restore_quarantined_item(result.quarantined_item.item_id)
            with open(restored_path, "rb") as stream:
                self.assertEqual(stream.read(), b"temporary content")
            self.assertEqual(list_quarantined_items(), [])
            actions = [event["action"] for event in read_recent_audit_events()]
            self.assertIn("quarantine", actions)
            self.assertIn("quarantine_restore", actions)

    def test_quarantine_expiry_purges_only_after_retention(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
            source = os.path.join(tmp, "expired.tmp")
            with open(source, "wb") as stream:
                stream.write(b"expired")
            item = self._make_detected_file(source, "system_temp")
            result = clean_detected_item(item, "quarantine", ManagedPolicy(), retention_days=1)
            quarantined = result.quarantined_item
            self.assertIsNotNone(quarantined)
            quarantined_at = datetime.fromisoformat(quarantined.quarantined_at.replace("Z", "+00:00"))

            count, errors = expire_quarantined_items(
                1,
                now=quarantined_at + timedelta(days=1, seconds=1),
                policy=ManagedPolicy(),
            )

            self.assertEqual((count, errors), (1, []))
            self.assertFalse(os.path.lexists(quarantined.payload_path))
            self.assertEqual(list_quarantined_items(), [])

    def test_quarantine_purge_obeys_permanent_delete_policy(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
            source = os.path.join(tmp, "protected.tmp")
            with open(source, "wb") as stream:
                stream.write(b"keep until policy allows purge")
            result = clean_detected_item(
                self._make_detected_file(source, "system_temp"),
                "quarantine",
                ManagedPolicy(),
                retention_days=1,
            )
            quarantined = result.quarantined_item
            self.assertIsNotNone(quarantined)

            with self.assertRaises(PolicyConfigurationError):
                purge_quarantined_item(
                    quarantined.item_id,
                    policy=ManagedPolicy(disable_permanent_delete=True),
                )
            count, errors = expire_quarantined_items(
                1,
                now=datetime.fromisoformat(quarantined.quarantined_at.replace("Z", "+00:00")) + timedelta(days=2),
                policy=ManagedPolicy(disable_permanent_delete=True),
            )

            self.assertEqual(count, 0)
            self.assertTrue(errors)
            self.assertTrue(os.path.isfile(quarantined.payload_path))

    def test_quarantine_refuses_reparse_points_in_manifest_paths(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
            redirected_parent = os.path.join(tmp, "redirected")
            target = os.path.join(tmp, "target")
            os.makedirs(redirected_parent)
            os.makedirs(target)
            item_id = "0123456789abcdef0123456789abcdef"
            redirected_item = os.path.join(target, item_id)
            os.makedirs(redirected_item)
            victim = os.path.join(redirected_item, "important.txt")
            with open(victim, "w", encoding="utf-8") as stream:
                stream.write("must remain untouched")

            link_path = os.path.join(redirected_parent, ".PCMoppingQuarantine")
            if os.name != "nt":
                self.skipTest("Les jonctions Windows ne sont testées que sous Windows.")
            junction = subprocess.run(
                ["cmd.exe", "/c", f'mklink /J "{link_path}" "{target}"'],
                capture_output=True,
                text=True,
                check=False,
            )
            if junction.returncode:
                self.skipTest(f"Les jonctions de répertoire ne sont pas disponibles : {junction.stderr or junction.stdout}")

            manifest_dir = os.path.join(tmp, "PCMopping", "Quarantine", "metadata")
            os.makedirs(manifest_dir, exist_ok=True)
            manifest_path = os.path.join(manifest_dir, f"{item_id}.json")
            with open(manifest_path, "w", encoding="utf-8") as stream:
                json.dump(
                    {
                        "schema_version": 1,
                        "item_id": item_id,
                        "original_path": os.path.join(redirected_parent, "important.txt"),
                        "category_id": "system_temp",
                        "risk": "low",
                        "size": os.path.getsize(victim),
                        "quarantined_at": "2026-01-01T00:00:00Z",
                        "expires_at": "2026-04-01T00:00:00Z",
                        "state": "quarantined",
                    },
                    stream,
                )

            with self.assertRaises(QuarantineError):
                purge_quarantined_item(item_id, policy=ManagedPolicy())
            self.assertTrue(os.path.isfile(victim))

    def test_quarantine_restore_never_overwrites_a_new_file(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
            source = os.path.join(tmp, "conflict.tmp")
            with open(source, "wb") as stream:
                stream.write(b"original")
            result = clean_detected_item(
                self._make_detected_file(source, "system_temp"),
                "quarantine",
                ManagedPolicy(),
                retention_days=90,
            )
            with open(source, "wb") as stream:
                stream.write(b"new")

            with self.assertRaises(FileExistsError):
                restore_quarantined_item(result.quarantined_item.item_id)

            with open(source, "rb") as stream:
                self.assertEqual(stream.read(), b"new")
            self.assertTrue(os.path.isfile(result.quarantined_item.payload_path))

    def test_audit_failure_blocks_permanent_file_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = os.path.join(tmp, "keep.tmp")
            with open(source, "wb") as stream:
                stream.write(b"must remain")
            detected = self._make_detected_file(source, "system_temp")

            with patch("pcmopping.core.audit.audit_directory", side_effect=AuditLogError("disk unavailable")):
                with self.assertRaises(AuditLogError):
                    clean_detected_item(
                        detected,
                        "permanent",
                        ManagedPolicy(),
                        retention_days=90,
                    )

            self.assertTrue(os.path.isfile(source))

    def test_managed_policy_blocks_irreversible_cleanup_modes(self):
        policy = ManagedPolicy(require_quarantine=True)
        with self.assertRaises(PolicyConfigurationError):
            policy.check_deletion_mode("permanent")
        policy.check_deletion_mode("quarantine")

    def test_auto_clean_isolated_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            f_low = os.path.join(tmp, "auto_clean_me.tmp")
            f_med = os.path.join(tmp, "keep_backup.bak")
            with open(f_low, "wb") as f:
                f.write(b"tmp_payload")
            with open(f_med, "wb") as f:
                f.write(b"bak_payload")
            _age_file(f_low)

            cfg = AppConfig(use_trash=False, detect_empty_dirs=False, detect_duplicates=False)
            cfg.save = lambda: None  # Ne pas écrire la config utilisateur pendant le test
            with patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
                rc = _run_auto_clean(config=cfg, mode="custom", custom_paths=[tmp])
            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(f_low))
            self.assertTrue(os.path.exists(f_med))
            self.assertTrue(any(h.get("action_type") == "Auto-Clean Planifié" for h in cfg.history))

    def test_gui_navigation_theme_filter_and_deletion(self):
        from pcmopping.ui.app import CleaningProgress, PCMoppingApp, resource_path
        from pcmopping.ui.theme import COLORS, get_theme_mode, set_theme_mode

        self.assertTrue(os.path.isfile(resource_path(os.path.join("assets", "icon.ico"))))

        # Après le test (variables locales libérées), attendre les chargements d'arrière-plan
        # puis collecter les widgets Tk sur le thread principal, jamais depuis un autre thread.
        self.addCleanup(_collect_tk_garbage_on_main_thread)
        orig_theme = get_theme_mode()
        # Ce test vérifie la navigation : les énumérations système lentes (schtasks peut prendre
        # plus d'une minute sur un runner CI) sont couvertes par test_registry_helpers_and_system_tools.
        for target in ("get_scheduled_tasks_list", "get_installed_programs", "get_browser_extensions"):
            fast = patch(f"pcmopping.ui.tools_pages.{target}", return_value=[])
            fast.start()
            self.addCleanup(fast.stop)
        with tempfile.TemporaryDirectory() as tmp:
            patcher = patch.dict(os.environ, {"LOCALAPPDATA": tmp, "APPDATA": tmp})
            patcher.start()
            self.addCleanup(patcher.stop)
            f_del = os.path.join(tmp, "remove_me.tmp")
            f_keep = os.path.join(tmp, "keep_me.bak")
            with open(f_del, "wb") as f:
                f.write(b"12345")
            with open(f_keep, "wb") as f:
                f.write(b"67890")
            _age_file(f_del)

            cfg = AppConfig(detect_empty_dirs=False, detect_duplicates=False)
            scanner = Scanner()
            scanner.start_scan(mode="custom", custom_paths=[tmp], config=cfg)
            scanner._thread.join(timeout=10)

            app = PCMoppingApp()
            app.withdraw()
            app.scanner = scanner
            for page in ("home", "scan", "results", "disk", "registry", "tools", "quarantine", "settings", "history"):
                app.show_page(page)
                app.update_idletasks()

            # Bascule monochrome Clair -> Sombre
            app.set_ui_theme("light")
            self.assertEqual(COLORS["bg_dark"], "#FAFAFA")
            app.set_ui_theme("dark")
            self.assertEqual(COLORS["bg_dark"], "#09090B")

            # Onglets Outils Pro
            app.show_page("tools")
            tools_page = app.content.winfo_children()[0]
            for tab_name in ("Démarrage", "Programmes", "Extensions", "Tâches", "Broyeur & Disque", "Processus & DNS"):
                tools_page.tabs.set(tab_name)
                tools_page._on_tab_change()
                app.update_idletasks()

            app.show_page("results")
            results_page = app.content.winfo_children()[0]
            results_page.search_var.set("remove_me")
            results_page._apply_filters()
            self.assertEqual(len(results_page.filtered_items), 1)

            to_delete = [it for it in app.scanner.results if it.selected]
            dlg = CleaningProgress(results_page, app, to_delete, delete_mode="shred1")
            while not dlg._done:
                app.update()
                time.sleep(0.02)
            dlg._close()

            self.assertFalse(os.path.exists(f_del))
            self.assertTrue(os.path.exists(f_keep))
            app.destroy()
            patcher.stop()
            set_theme_mode(orig_theme)

    def test_shortcuts_roundtrip_and_broken_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "PCMopping.exe")
            with open(exe, "wb") as f:
                f.write(b"MZ")
            lnk = os.path.join(tmp, "links", "PCMopping.lnk")
            create_shortcut(lnk, exe, arguments="--uninstall", description="Test shortcut")
            self.assertTrue(os.path.isfile(lnk))
            target, is_virt = resolve_lnk_target(lnk)
            self.assertFalse(is_virt)
            self.assertEqual(os.path.normcase(target), os.path.normcase(exe))
            self.assertFalse(is_broken_shortcut(lnk)[0])
            os.remove(exe)
            self.assertTrue(is_broken_shortcut(lnk)[0])

    def test_installer_validation_extract_install_and_uninstall_isolated(self):
        self.assertFalse(validate_install_dir("")[0])
        self.assertFalse(validate_install_dir("C:\\")[0])
        self.assertFalse(validate_install_dir(os.environ.get("WINDIR", r"C:\Windows"))[0])
        self.assertFalse(validate_install_dir("relative_dir")[0])
        self.assertFalse(validate_install_dir(r"\\server\share\PCMopping")[0])

        with tempfile.TemporaryDirectory() as tmp:
            non_empty = os.path.join(tmp, "OtherFolder")
            os.makedirs(non_empty)
            with open(os.path.join(non_empty, "unrelated.txt"), "w", encoding="utf-8") as f:
                f.write("keep me")
            self.assertFalse(validate_install_dir(non_empty)[0])

            bad_zip = os.path.join(tmp, "bad.zip")
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", "pwned")
            with self.assertRaises(ValueError):
                extract_payload_zip(bad_zip, os.path.join(tmp, "ZipTarget"))

            good_zip = os.path.join(tmp, "payload.zip")
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr(APP_EXE_NAME, b"MZ-MOCK")
                zf.writestr("_internal/readme.txt", "ok")

            install_dir = os.path.join(tmp, "CustomDir", "PCMopping")
            desktop_dir = os.path.join(tmp, "Desktop")
            start_menu_dir = os.path.join(tmp, "StartMenuPrograms")
            user_data_dir = os.path.join(tmp, "UserData", "PCMopping")
            os.makedirs(user_data_dir)
            with open(os.path.join(user_data_dir, "config.json"), "w", encoding="utf-8") as f:
                f.write("{}")

            self.assertTrue(validate_install_dir(install_dir)[0])
            res = install_pcmopping(
                install_dir,
                good_zip,
                create_desktop_shortcut=True,
                create_start_menu_shortcut=True,
                desktop_dir=desktop_dir,
                start_menu_dir=start_menu_dir,
                register_windows_uninstall=False,
            )
            self.assertEqual(res.files_extracted, 2)
            self.assertTrue(os.path.isfile(res.exe_path))
            self.assertIsNotNone(res.desktop_shortcut_path)
            self.assertTrue(os.path.isfile(res.desktop_shortcut_path))
            self.assertIsNotNone(res.start_menu_shortcut_path)
            self.assertTrue(os.path.isfile(res.start_menu_shortcut_path))
            self.assertTrue(
                os.path.isfile(os.path.join(start_menu_dir, "PCMopping", "Désinstaller PCMopping.lnk"))
            )
            desk_target, _ = resolve_lnk_target(res.desktop_shortcut_path)
            self.assertEqual(os.path.normcase(desk_target), os.path.normcase(res.exe_path))

            ok_uninst, _ = uninstall_pcmopping(
                install_dir,
                remove_user_data=True,
                schedule_self_delete=False,
                desktop_dir=desktop_dir,
                start_menu_dir=start_menu_dir,
                user_data_dirs=[user_data_dir],
            )
            self.assertTrue(ok_uninst)
            self.assertFalse(os.path.exists(install_dir))
            self.assertFalse(os.path.exists(res.desktop_shortcut_path))
            self.assertFalse(os.path.exists(res.start_menu_shortcut_path))
            self.assertFalse(os.path.exists(user_data_dir))

    def test_security_hardening_csv_uninstaller_and_tasks(self):
        from pcmopping.ui.app import sanitize_csv_cell

        for payload in ("=1+1", "+cmd|' /C calc'!A0", "-2+3", "@SUM(1,1)", "\t=cmd", "\r+cmd"):
            self.assertEqual(sanitize_csv_cell(payload), "'" + payload)
        self.assertEqual(sanitize_csv_cell("normal_file.tmp"), "normal_file.tmp")
        self.assertEqual(sanitize_csv_cell(4096), 4096)

        with tempfile.TemporaryDirectory() as tmp:
            app_dir = os.path.join(tmp, "Program Files", "My App")
            os.makedirs(app_dir)
            uninst_exe = os.path.join(app_dir, "unins000.exe")
            with open(uninst_exe, "wb") as f:
                f.write(b"MZ")

            exe_u, cmd_u = parse_uninstall_command(f"{uninst_exe} /SILENT /NORESTART")
            self.assertEqual(os.path.normcase(exe_u or ""), os.path.normcase(uninst_exe))
            self.assertEqual(cmd_u, f'"{os.path.abspath(uninst_exe)}" /SILENT /NORESTART')

            exe_q, _ = parse_uninstall_command(f'"{uninst_exe}" /S')
            self.assertEqual(os.path.normcase(exe_q or ""), os.path.normcase(uninst_exe))

            self.assertEqual(parse_uninstall_command("https://example.com/uninstall")[0], None)
            self.assertEqual(parse_uninstall_command(r"C:\DoesNotExist\uninst.exe /S")[0], None)

        self.assertFalse(set_scheduled_task_enabled("missing_leading_slash", True)[0])

    def test_shred_path_refuses_reparse_point_traversal(self):
        from types import SimpleNamespace

        from pcmopping.core import system_tools

        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "reparse_folder")
            os.makedirs(target)
            secret = os.path.join(target, "do_not_wipe.txt")
            with open(secret, "w", encoding="utf-8") as f:
                f.write("keep intact")
            real_lstat = os.lstat
            with patch.object(
                system_tools.os,
                "lstat",
                side_effect=lambda p: (
                    SimpleNamespace(st_file_attributes=0x0400)
                    if os.path.normcase(p) == os.path.normcase(target)
                    else real_lstat(p)
                ),
            ):
                deleted, _, _ = shred_path(target, passes=1)
                self.assertEqual(deleted, 0)
            self.assertTrue(os.path.isfile(secret))

    def test_windowed_none_stdio_guards(self):
        import main as app_main
        import setup_main
        from pcmopping.ui import ensure_stdio_streams

        orig_out, orig_err = sys.stdout, sys.stderr
        try:
            for fn in (ensure_stdio_streams, app_main._ensure_stdio, setup_main._ensure_stdio):
                sys.stdout = None
                sys.stderr = None
                fn()
                self.assertIsNotNone(sys.stdout)
                self.assertIsNotNone(sys.stderr)
                sys.stderr.write("windowed ok\n")
        finally:
            for s in (sys.stdout, sys.stderr):
                if s is not None and s not in (orig_out, orig_err):
                    try:
                        s.close()
                    except OSError:
                        pass
            sys.stdout, sys.stderr = orig_out, orig_err

    def test_ai_advisor_extensions_and_old_installers(self):
        now = 2_000_000_000.0
        env_item = self._make_detected_file(
            r"C:\Temp\app\.env",
            "system_temp",
            risk="low",
            modified=now - 10 * 86_400,
        )
        self.assertEqual(advise_file(env_item, now=now).verdict, "Important — Conserver")

        old_setup = self._make_detected_file(
            r"C:\Users\demo\Downloads\setup_tool.exe",
            "installer_cache",
            risk="low",
            modified=now - 60 * 86_400,
        )
        self.assertEqual(advise_file(old_setup, now=now).verdict, "Probablement inutile")

    def test_setup_and_uninstall_wizard_ui_smoke(self):
        from pcmopping.core.installer_ops import APP_EXE_NAME
        from pcmopping.ui.setup_wizard import SetupWizardApp, UninstallWizardApp
        from pcmopping.ui.theme import COLORS, get_theme_mode, set_theme_mode

        self.addCleanup(_collect_tk_garbage_on_main_thread)

        orig_theme = get_theme_mode()
        with tempfile.TemporaryDirectory() as tmp:
            custom_target = os.path.join(tmp, "Apps", "PCMopping")
            mock_desktop = os.path.join(tmp, "Desktop")
            mock_sm = os.path.join(tmp, "StartMenu")
            mock_zip = os.path.join(tmp, "payload.zip")
            with zipfile.ZipFile(mock_zip, "w") as zf:
                zf.writestr(APP_EXE_NAME, b"MZ-MOCK")
                zf.writestr("_internal/marker.txt", "ok")

            with patch.dict(os.environ, {"LOCALAPPDATA": tmp, "APPDATA": tmp}, clear=False):
                setup = SetupWizardApp(payload_zip=mock_zip, initial_install_dir=custom_target)
                deadline = time.time() + 1.5
                while time.time() < deadline:
                    setup.update()
                    if setup.winfo_viewable() == 1:
                        break
                    time.sleep(0.05)

                self.assertEqual(setup.state(), "normal")
                self.assertEqual(setup.winfo_viewable(), 1)
                self.assertEqual(setup.install_dir_var.get(), custom_target)
                self.assertTrue(setup.desktop_shortcut_var.get())
                self.assertTrue(setup.start_menu_shortcut_var.get())

                setup._toggle_theme()
                setup.update()
                toggled_bg = COLORS["bg_dark"]
                setup._toggle_theme()
                setup.update()
                self.assertNotEqual(toggled_bg, COLORS["bg_dark"])
                self.assertEqual(setup.install_dir_var.get(), custom_target)

                # Exécution réelle du workflow UI d'installation de bout en bout (isolée sans HKCU)
                with (
                    patch("pcmopping.core.installer_ops.get_desktop_dir", return_value=mock_desktop),
                    patch("pcmopping.core.installer_ops.get_start_menu_programs_dir", return_value=mock_sm),
                    patch("pcmopping.core.installer_ops._select_uninstall_hive", return_value=0),
                ):
                    setup._start_install()
                    inst_deadline = time.time() + 10.0
                    while setup._step != "done" and time.time() < inst_deadline:
                        setup.update()
                        time.sleep(0.03)
                self.assertEqual(setup._step, "done")
                self.assertEqual(setup._install_error, "")
                self.assertTrue(os.path.isfile(os.path.join(custom_target, APP_EXE_NAME)))
                self.assertTrue(os.path.isfile(os.path.join(mock_desktop, "PCMopping.lnk")))
                self.assertTrue(os.path.isfile(os.path.join(mock_sm, "PCMopping", "PCMopping.lnk")))
                setup.destroy()

                uninst = UninstallWizardApp(custom_target)
                u_deadline = time.time() + 1.5
                while time.time() < u_deadline:
                    uninst.update()
                    if uninst.winfo_viewable() == 1:
                        break
                    time.sleep(0.05)
                self.assertEqual(uninst.winfo_viewable(), 1)
                uninst._toggle_theme()
                uninst.update()
                with (
                    patch("pcmopping.core.installer_ops.get_desktop_dir", return_value=mock_desktop),
                    patch("pcmopping.core.installer_ops.get_start_menu_programs_dir", return_value=mock_sm),
                    patch("pcmopping.core.installer_ops._delete_reg_key_if_present"),
                ):
                    uninst._run_uninstall()
                self.assertTrue(uninst._done)
                self.assertFalse(os.path.exists(custom_target))
                self.assertFalse(os.path.exists(os.path.join(mock_desktop, "PCMopping.lnk")))
                uninst.destroy()
            set_theme_mode(orig_theme)

    def test_cloud_placeholders_atomic_persistence_and_cli(self):
        from types import SimpleNamespace

        from pcmopping.ui.theme import load_ui_theme, save_ui_theme

        with tempfile.TemporaryDirectory() as tmp:
            cloud_file = os.path.join(tmp, "placeholder.tmp")
            with open(cloud_file, "wb") as f:
                f.write(b"placeholder")
            fake_stat = SimpleNamespace(
                st_mode=0o100644,
                st_size=4096,
                st_mtime=time.time() - 86400,
                st_atime=time.time() - 86400,
                st_ctime=time.time() - 86400,
                st_file_attributes=0x00400000,  # FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
            )
            fake_entry = SimpleNamespace(
                path=cloud_file,
                name="placeholder.tmp",
                is_symlink=lambda: False,
                stat=lambda follow_symlinks=False: fake_stat,
            )
            with patch.dict(os.environ, {"LOCALAPPDATA": tmp, "APPDATA": tmp}, clear=False):
                cfg = AppConfig.load()
                cfg.unused_days = 45
                cfg.save()
                loaded = AppConfig.load()
                self.assertEqual(loaded.unused_days, 45)

                save_ui_theme("light")
                self.assertEqual(load_ui_theme(), "light")
                save_ui_theme("dark")
                self.assertEqual(load_ui_theme(), "dark")

                # Vérifie qu'un placeholder cloud OneDrive est toujours détecté & ignoré par le scanner
                _, is_reparse, is_cloud = Scanner._entry_flags(fake_entry)
                self.assertFalse(is_reparse)
                self.assertTrue(is_cloud)

            # Vérifie le point d'entrée CLI --auto-clean en sous-processus réel sur dossier isolé
            scan_box = os.path.join(tmp, "cli_scan_box")
            os.makedirs(scan_box, exist_ok=True)
            cli_junk = os.path.join(scan_box, "stale.tmp")
            with open(cli_junk, "wb") as f:
                f.write(b"stale-tmp-data")
            _age_file(cli_junk)

            proc = subprocess.run(
                [
                    sys.executable,
                    os.path.join(os.path.dirname(os.path.dirname(__file__)), "main.py"),
                    "--auto-clean",
                    "--path",
                    scan_box,
                ],
                env={**os.environ, "LOCALAPPDATA": tmp, "APPDATA": tmp, "TEMP": tmp, "TMP": tmp},
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("PCMopping Auto-Clean:", proc.stdout)
            self.assertFalse(os.path.exists(cli_junk))


if __name__ == "__main__":
    unittest.main(verbosity=2)
