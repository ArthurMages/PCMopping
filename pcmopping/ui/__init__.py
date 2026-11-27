"""
Interface utilisateur CustomTkinter de PCMopping (thème monochrome & vues).
"""

from pcmopping.ui.app import CleaningProgress, PCMoppingApp, resource_path
from pcmopping.ui.theme import (
    COLORS,
    DARK_PALETTE,
    FONTS,
    LIGHT_PALETTE,
    get_theme_mode,
    set_theme_mode,
)
from pcmopping.ui.tools_pages import (
    DiskAnalyzerPage,
    HistoryPage,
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
    "RegistryPage",
    "SettingsPage",
    "ToolsPage",
    "get_theme_mode",
    "resource_path",
    "set_theme_mode",
]
