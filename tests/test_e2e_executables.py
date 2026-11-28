"""
Suite de tests end-to-end sur les exécutables PyInstaller compilés :
  - Vérifie l'intégrité des archives PYZ (stdlib + pcmopping)
  - Vérifie l'ouverture réelle de fenêtre visible (TkTopLevel, sans dialogue d'erreur #32770)
    pour `dist/app/PCMopping/PCMopping.exe` et `dist/installer/PCMopping-Setup-<version>.exe`
  - Extrait le véritable `payload.zip` embarqué dans l'installateur, installe l'application dans un
    dossier temporaire isolé avec raccourcis .lnk, lance le binaire installé, puis désinstalle proprement.
"""

import ctypes
import ctypes.wintypes as w
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import psutil
from PyInstaller.archive.readers import CArchiveReader

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import pcmopping  # noqa: E402
from installer.pack_payload import verify_built_exe  # noqa: E402
from pcmopping.core.installer_ops import install_pcmopping, uninstall_pcmopping  # noqa: E402
from pcmopping.core.lnk_parser import resolve_lnk_target  # noqa: E402


def _collect_process_windows(pids: set[int]) -> list[tuple[int, str, str, bool]]:
    u32 = ctypes.windll.user32
    found: list[tuple[int, str, str, bool]] = []

    @ctypes.WINFUNCTYPE(w.BOOL, w.HWND, w.LPARAM)
    def _cb(hwnd, _):
        pid = w.DWORD()
        u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if pid.value in pids:
            title_buf = ctypes.create_unicode_buffer(256)
            u32.GetWindowTextW(hwnd, title_buf, 256)
            cls_buf = ctypes.create_unicode_buffer(128)
            u32.GetClassNameW(hwnd, cls_buf, 128)
            found.append((pid.value, cls_buf.value, title_buf.value, bool(u32.IsWindowVisible(hwnd))))
        return True

    u32.EnumWindows(_cb, 0)
    return found


def _assert_exe_opens_visible_window(
    cmd: list[str],
    expected_title_substr: str,
    *,
    cwd: str | None = None,
    timeout_sec: float = 20.0,
) -> None:
    proc = subprocess.Popen(cmd, cwd=cwd)
    try:
        deadline = time.time() + timeout_sec
        last_wins: list[tuple[int, str, str, bool]] = []
        while time.time() < deadline:
            pids = {proc.pid}
            try:
                pids |= {c.pid for c in psutil.Process(proc.pid).children(recursive=True)}
            except psutil.Error:
                pass
            last_wins = _collect_process_windows(pids)
            for _, cls, title, vis in last_wins:
                if cls == "#32770" and vis:
                    raise AssertionError(f"Boîte d'erreur inattendue détectée pour {cmd[0]} : {title!r} ({last_wins})")
                if cls == "TkTopLevel" and vis and expected_title_substr in title:
                    return
            if proc.poll() is not None and not last_wins:
                raise AssertionError(f"Le processus {cmd[0]} s'est arrêté prématurément (code={proc.returncode})")
            time.sleep(0.35)
        raise AssertionError(f"Aucune fenêtre visible '{expected_title_substr}' détectée dans {timeout_sec}s : {last_wins}")
    finally:
        pids = {proc.pid}
        try:
            pids |= {c.pid for c in psutil.Process(proc.pid).children(recursive=True)}
        except psutil.Error:
            pass
        for pid in pids:
            try:
                psutil.Process(pid).terminate()
            except psutil.Error:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


class TestCompiledExecutablesE2E(unittest.TestCase):
    """Vérifie les binaires compilés localement ou sur CI après build.bat."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app_exe = os.path.join(ROOT, "dist", "app", "PCMopping", "PCMopping.exe")
        cls.setup_exe = os.path.join(ROOT, "dist", "installer", f"PCMopping-Setup-{pcmopping.__version__}.exe")
        if not (os.path.isfile(cls.app_exe) and os.path.isfile(cls.setup_exe)):
            raise unittest.SkipTest("Les binaires dist/ ne sont pas encore compilés (exécutez build.bat).")

    def test_01_compiled_archives_contain_stdlib_and_package(self):
        self.assertTrue(verify_built_exe(self.app_exe))
        self.assertTrue(verify_built_exe(self.setup_exe))

    def test_02_compiled_app_and_setup_open_real_visible_windows(self):
        _assert_exe_opens_visible_window(
            [self.app_exe],
            "PCMopping",
            cwd=os.path.dirname(self.app_exe),
            timeout_sec=20.0,
        )
        _assert_exe_opens_visible_window(
            [self.setup_exe],
            f"Installation — PCMopping {pcmopping.__version__}",
            timeout_sec=25.0,
        )

    def test_03_full_payload_install_launch_and_uninstall_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            reader = CArchiveReader(self.setup_exe)
            self.assertIn("payload.zip", reader.toc)
            payload_zip = os.path.join(tmp, "payload.zip")
            with open(payload_zip, "wb") as out_f:
                out_f.write(reader.extract("payload.zip"))
            self.assertGreater(os.path.getsize(payload_zip), 1_000_000)

            install_dir = os.path.join(tmp, "Installed", "PCMopping")
            desk_dir = os.path.join(tmp, "Desktop")
            sm_dir = os.path.join(tmp, "StartMenuPrograms")

            with patch("pcmopping.core.installer_ops._select_uninstall_hive", return_value=0):
                res = install_pcmopping(
                    install_dir,
                    payload_zip,
                    create_desktop_shortcut=True,
                    create_start_menu_shortcut=True,
                    desktop_dir=desk_dir,
                    start_menu_dir=sm_dir,
                    register_windows_uninstall=False,
                )

            self.assertTrue(os.path.isfile(res.exe_path))
            self.assertIsNotNone(res.desktop_shortcut_path)
            target_lnk, _ = resolve_lnk_target(res.desktop_shortcut_path)
            self.assertEqual(os.path.normcase(target_lnk), os.path.normcase(res.exe_path))

            # Vérifie que l'application installée démarre réellement depuis son dossier d'installation
            _assert_exe_opens_visible_window(
                [res.exe_path],
                "PCMopping",
                cwd=install_dir,
                timeout_sec=20.0,
            )

            ok, msg = uninstall_pcmopping(
                install_dir,
                remove_user_data=False,
                schedule_self_delete=False,
                desktop_dir=desk_dir,
                start_menu_dir=sm_dir,
            )
            self.assertTrue(ok, msg)
            self.assertFalse(os.path.exists(install_dir))
            self.assertFalse(os.path.exists(res.desktop_shortcut_path))


if __name__ == "__main__":
    unittest.main(verbosity=2)
