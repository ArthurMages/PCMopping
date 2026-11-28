"""
Interface utilisateur CustomTkinter de PCMopping (thème monochrome & vues).
"""

import os as _os
import sys as _sys


def ensure_stdio_streams() -> None:
    """Garantit que sys.stdout et sys.stderr ne sont jamais None en mode --windowed."""
    if _sys.stdout is None:
        _sys.stdout = open(_os.devnull, "w", encoding="utf-8")
    if _sys.stderr is None:
        _sys.stderr = open(_os.devnull, "w", encoding="utf-8")


ensure_stdio_streams()

from pcmopping.ui.app import CleaningProgress, PCMoppingApp, resource_path  # noqa: E402
from pcmopping.ui.setup_wizard import SetupWizardApp, UninstallWizardApp  # noqa: E402
from pcmopping.ui.theme import (  # noqa: E402
    COLORS,
    DARK_PALETTE,
    FONTS,
    LIGHT_PALETTE,
    get_theme_mode,
    set_theme_mode,
)
from pcmopping.ui.tools_pages import (  # noqa: E402
    DiskAnalyzerPage,
    HistoryPage,
    QuarantinePage,
    RegistryPage,
    SettingsPage,
    ToolsPage,
)

__all__ = [
    "COLORS",
    "CleaningProgress",
    "DARK_PALETTE",
    "DiskAnalyzerPage",
    "FONTS",
    "HistoryPage",
    "LIGHT_PALETTE",
    "PCMoppingApp",
    "QuarantinePage",
    "RegistryPage",
    "SettingsPage",
    "SetupWizardApp",
    "ToolsPage",
    "UninstallWizardApp",
    "get_theme_mode",
    "resource_path",
    "set_theme_mode",
]
