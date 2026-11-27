"""
PCMopping - Nettoyeur & inspecteur de fichiers intelligent pour Windows
Point d'entrée de l'application
"""

import ctypes
import os
import sys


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
    _enable_dpi_awareness()

    if not getattr(sys, "frozen", False):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        if base_dir not in sys.path:
            sys.path.insert(0, base_dir)

    from app import PCMoppingApp

    app = PCMoppingApp()
    app.mainloop()


if __name__ == "__main__":
    main()
