"""
Suite de tests automatisés pour PCMopping :
  - Utilitaires & parseur binaire .lnk
  - Scanner multi-catégories, exclusions, doublons SHA-256
  - Analyseur d'espace disque (y compris exactitude du Top 200)
  - Nettoyeur de Registre (détection fichiers absents & formatage)
  - Broyeur sécurisé, effacement espace libre, specs système & énumérations
  - Mode CLI --auto-clean sur répertoire temporaire isolé
  - Thème monochrome Sombre / Clair & Interface graphique (8 pages + 6 onglets Outils)
"""

import json
import os
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pcmopping
from main import _run_auto_clean
from pcmopping.core.ai_advisor import (
    AIReviewError,
    LLMReviewSettings,
    advise_file,
    request_second_opinion,
)
from pcmopping.core.config import AppConfig
from pcmopping.core.disk_analyzer import DiskAnalyzer
from pcmopping.core.lnk_parser import is_broken_shortcut, resolve_lnk_target
from pcmopping.core.registry_cleaner import _extract_local_target, _format_reg_value
from pcmopping.core.scanner import CATEGORIES, DetectedFile, Scanner, human_size
from pcmopping.core.system_tools import (
    _resolve_root_entrypoint,
    get_browser_extensions,
    get_installed_programs,
    get_running_processes,
    get_scheduled_task_status,
    get_scheduled_tasks_list,
    get_startup_items,
    get_system_specs,
    shred_path,
    wipe_free_space,
)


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

    def test_llm_second_opinion_sends_only_minimal_metadata(self):
        item = self._make_detected_file(
            "C:\\Users\\Alice\\Documents\\secret.docx",
            "unused_files",
            risk="medium",
        )
        response = mock.MagicMock()
        response.read.return_value = json.dumps(
            {"message": {"content": "À vérifier : la date seule ne suffit pas."}}
        ).encode("utf-8")
        response_context = mock.MagicMock()
        response_context.__enter__.return_value = response
        settings = LLMReviewSettings(
            provider="ollama",
            endpoint="http://127.0.0.1:11434",
            model="test-model",
            api_key_env="PCMOPPING_AI_API_KEY",
        )

        with mock.patch(
            "pcmopping.core.ai_advisor.urllib.request.urlopen",
            return_value=response_context,
        ) as urlopen:
            answer = request_second_opinion(item, settings)

        request = urlopen.call_args.args[0]
        request_payload = json.loads(request.data)
        metadata = json.loads(request_payload["messages"][1]["content"])
        self.assertNotIn("secret.docx", request.data.decode("utf-8"))
        self.assertIn('".docx"', request.data.decode("utf-8"))
        self.assertNotIn("Alice", request.data.decode("utf-8"))
        self.assertNotIn("C:\\Users", request.data.decode("utf-8"))
        self.assertNotIn("path", metadata)
        self.assertNotIn("content", metadata)
        self.assertEqual(answer, "À vérifier : la date seule ne suffit pas.")

    def test_remote_llm_endpoint_requires_https(self):
        item = self._make_detected_file("C:\\Temp\\sample.tmp", "system_temp")
        settings = LLMReviewSettings(
            provider="openai_compatible",
            endpoint="http://api.example.test",
            model="test-model",
            api_key_env="PCMOPPING_AI_API_KEY",
        )
        with self.assertRaises(AIReviewError):
            request_second_opinion(item, settings)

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
            p_init = os.path.join(tmp, "__init__.py")
            open(p_init, "wb").close()

            p_edir = os.path.join(tmp, "dossier_vide")
            os.makedirs(p_edir)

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

        self.assertEqual(pcmopping.__version__, "1.0.0")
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

    def test_auto_clean_isolated_temp(self):
        with tempfile.TemporaryDirectory() as tmp:
            f_low = os.path.join(tmp, "auto_clean_me.tmp")
            f_med = os.path.join(tmp, "keep_backup.bak")
            with open(f_low, "wb") as f:
                f.write(b"tmp_payload")
            with open(f_med, "wb") as f:
                f.write(b"bak_payload")

            cfg = AppConfig(use_trash=False, detect_empty_dirs=False, detect_duplicates=False)
            cfg.save = lambda: None  # Ne pas écrire la config utilisateur pendant le test
            rc = _run_auto_clean(config=cfg, mode="custom", custom_paths=[tmp])
            self.assertEqual(rc, 0)
            self.assertFalse(os.path.exists(f_low))
            self.assertTrue(os.path.exists(f_med))
            self.assertTrue(any(h.get("action_type") == "Auto-Clean Planifié" for h in cfg.history))

    def test_gui_navigation_theme_filter_and_deletion(self):
        from pcmopping.ui.app import CleaningProgress, PCMoppingApp, resource_path
        from pcmopping.ui.theme import COLORS, get_theme_mode, set_theme_mode

        self.assertTrue(os.path.isfile(resource_path(os.path.join("assets", "icon.ico"))))

        orig_theme = get_theme_mode()
        with tempfile.TemporaryDirectory() as tmp:
            f_del = os.path.join(tmp, "remove_me.tmp")
            f_keep = os.path.join(tmp, "keep_me.bak")
            with open(f_del, "wb") as f:
                f.write(b"12345")
            with open(f_keep, "wb") as f:
                f.write(b"67890")

            cfg = AppConfig(detect_empty_dirs=False, detect_duplicates=False)
            scanner = Scanner()
            scanner.start_scan(mode="custom", custom_paths=[tmp], config=cfg)
            scanner._thread.join(timeout=10)

            app = PCMoppingApp()
            app.withdraw()
            app.scanner = scanner
            for page in ("home", "scan", "results", "disk", "registry", "tools", "settings", "history"):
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
            set_theme_mode(orig_theme)


if __name__ == "__main__":
    unittest.main(verbosity=2)
