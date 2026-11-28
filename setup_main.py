"""
PCMopping Setup - Point d'entrée de l'installateur graphique Windows (.exe)
"""

import ctypes
import os
import sys


def _ensure_stdio() -> None:
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")


def _enable_dpi_awareness() -> None:
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def main() -> None:
    _ensure_stdio()
    _enable_dpi_awareness()
    root_dir = os.path.dirname(os.path.abspath(__file__))
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)

    from pcmopping.ui.setup_wizard import SetupWizardApp

    app = SetupWizardApp()
    app.mainloop()


if __name__ == "__main__":
    main()
