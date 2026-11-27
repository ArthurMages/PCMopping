"""
PCMopping - Constantes de thème et styling ttk
Palette sombre moderne + configuration du Treeview pour affichage haute performance.
"""

from tkinter import ttk

COLORS = {
    # Arrière-plans
    "bg_dark": "#0F1419",
    "bg_sidebar": "#15202B",
    "bg_card": "#192734",
    "bg_card_alt": "#1D2D3D",
    "bg_card_hover": "#22303C",
    "bg_input": "#253341",
    "bg_selected": "#1B4366",
    # Accent
    "accent": "#1D9BF0",
    "accent_hover": "#1A8CD8",
    "accent_light": "#8ECDF8",
    # Sémantique
    "danger": "#F4212E",
    "danger_hover": "#DC1D29",
    "success": "#00BA7C",
    "success_light": "#00E699",
    "warning": "#FFD400",
    "warning_light": "#FFE97F",
    "purple": "#A855F7",
    # Texte
    "text_primary": "#E7E9EA",
    "text_secondary": "#8899A6",
    "text_muted": "#6E767D",
    # Bordures
    "border": "#2F3336",
    "scrollbar": "#3D4348",
    # Utilitaires
    "white": "#FFFFFF",
    "transparent": "transparent",
}

FONTS = {
    "title": ("Segoe UI", 24, "bold"),
    "heading": ("Segoe UI", 19, "bold"),
    "subheading": ("Segoe UI", 14, "bold"),
    "body": ("Segoe UI", 13),
    "body_bold": ("Segoe UI", 13, "bold"),
    "small": ("Segoe UI", 11),
    "small_bold": ("Segoe UI", 11, "bold"),
    "tiny": ("Segoe UI", 10),
    "mono": ("Consolas", 11),
    "icon_large": ("Segoe UI Emoji", 38),
    "icon_medium": ("Segoe UI Emoji", 24),
    "icon_small": ("Segoe UI Emoji", 16),
}


def apply_treeview_dark_style() -> ttk.Style:
    """Configure un style ttk sombre pour afficher des milliers de fichiers sans latence."""
    style = ttk.Style()
    style.theme_use("clam")

    style.configure(
        "PCMopping.Treeview",
        background=COLORS["bg_card"],
        foreground=COLORS["text_primary"],
        fieldbackground=COLORS["bg_card"],
        bordercolor=COLORS["border"],
        borderwidth=0,
        rowheight=30,
        font=("Segoe UI", 10),
    )
    style.map(
        "PCMopping.Treeview",
        background=[("selected", COLORS["bg_selected"])],
        foreground=[("selected", COLORS["white"])],
    )

    style.configure(
        "PCMopping.Treeview.Heading",
        background=COLORS["bg_sidebar"],
        foreground=COLORS["text_secondary"],
        bordercolor=COLORS["border"],
        borderwidth=1,
        relief="flat",
        font=("Segoe UI", 10, "bold"),
        padding=(8, 6),
    )
    style.map(
        "PCMopping.Treeview.Heading",
        background=[("active", COLORS["bg_card_hover"])],
        foreground=[("active", COLORS["accent_light"])],
    )

    style.configure(
        "PCMopping.Vertical.TScrollbar",
        background=COLORS["scrollbar"],
        troughcolor=COLORS["bg_dark"],
        bordercolor=COLORS["bg_dark"],
        arrowcolor=COLORS["text_secondary"],
        relief="flat",
    )
    style.configure(
        "PCMopping.Horizontal.TScrollbar",
        background=COLORS["scrollbar"],
        troughcolor=COLORS["bg_dark"],
        bordercolor=COLORS["bg_dark"],
        arrowcolor=COLORS["text_secondary"],
        relief="flat",
    )
    return style
