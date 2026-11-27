"""
PCMopping - Suite professionnelle de nettoyage & revue de fichiers Windows
Point d'entrée GUI et mode CLI planifié (--auto-clean).
"""

import argparse
import ctypes
import os
import sys
from typing import TYPE_CHECKING, List, Optional

if TYPE_CHECKING:
    from pcmopping.core.config import AppConfig


def _enable_dpi_awareness() -> None:
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def _run_auto_clean(
    config: Optional["AppConfig"] = None,
    mode: str = "quick",
    custom_paths: Optional[List[str]] = None,
) -> int:
    """Mode silencieux pour le Planificateur de tâches Windows (nettoie uniquement les items sans risque)."""
    from pcmopping.core.config import AppConfig
    from pcmopping.core.scanner import Scanner, human_size

    cfg = config or AppConfig.load()
    sc = Scanner()
    sc.start_scan(mode=mode, custom_paths=custom_paths, config=cfg)
    if sc._thread:
        sc._thread.join()

    safe_items = [it for it in sc.results if it.risk == "low" and it.selected and not it.is_dir]
    deleted = 0
    freed = 0
    errors = 0

    try:
        from send2trash import send2trash
    except ImportError:
        send2trash = None

    use_trash = bool(cfg.use_trash and send2trash is not None)
    for it in safe_items:
        try:
            if not os.path.exists(it.path):
                continue
            if use_trash:
                send2trash(os.path.normpath(it.path))
            else:
                os.remove(it.path)
            deleted += 1
            freed += it.size
        except Exception:
            errors += 1

    cfg.add_history_entry(
        "Auto-Clean Planifié",
        deleted,
        freed,
        errors,
        "Corbeille" if use_trash else "Définitif",
    )
    print(f"PCMopping Auto-Clean: {deleted} files cleaned ({human_size(freed)}), {errors} errors.")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="PCMopping - Suite de nettoyage Windows")
    parser.add_argument("--auto-clean", action="store_true", help="Exécute un nettoyage rapide silencieux")
    args, _ = parser.parse_known_args()

    if not getattr(sys, "frozen", False):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        if base_dir not in sys.path:
            sys.path.insert(0, base_dir)

    if args.auto_clean:
        sys.exit(_run_auto_clean())

    _enable_dpi_awareness()
    from pcmopping.ui.app import PCMoppingApp

    app = PCMoppingApp()
    app.mainloop()


if __name__ == "__main__":
    main()
