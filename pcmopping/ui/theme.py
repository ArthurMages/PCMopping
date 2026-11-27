"""
PCMopping - Thème minimaliste monochrome (Noir / Blanc / Gris), styling ttk et helpers UI
Supporte le mode Sombre (#09090B) et le mode Clair (#FAFAFA) à la volée.
"""

import json
import os
import tempfile
import tkinter as tk
from tkinter import ttk
from typing import Callable, Dict, Optional

import customtkinter as ctk

from pcmopping.core.config import get_config_dir

DARK_PALETTE: Dict[str, str] = {
    # Surfaces
    "bg_dark": "#09090B",
    "bg_sidebar": "#111113",
    "bg_card": "#18181B",
    "bg_card_alt": "#1F1F23",
    "bg_card_hover": "#27272A",
    "bg_input": "#1F1F23",
    "bg_selected": "#2E2E34",
    # Primaire monochrome (Blanc sur Noir)
    "primary": "#FFFFFF",
    "primary_hover": "#E4E4E7",
    "primary_text": "#09090B",
    # Accents sobres (alias rétro-compatibles)
    "accent": "#FAFAFA",
    "accent_hover": "#E4E4E7",
    "accent_light": "#D4D4D8",
    # Sémantique monochrome
    "danger": "#FAFAFA",
    "danger_hover": "#E4E4E7",
    "success": "#E4E4E7",
    "success_light": "#FAFAFA",
    "warning": "#A1A1AA",
    "warning_light": "#D4D4D8",
    # Texte
    "text_primary": "#FAFAFA",
    "text_secondary": "#A1A1AA",
    "text_muted": "#71717A",
    # Bordures & barres
    "border": "#27272A",
    "border_strong": "#3F3F46",
    "scrollbar": "#3F3F46",
    # Utilitaires
    "white": "#FFFFFF",
    "transparent": "transparent",
}

LIGHT_PALETTE: Dict[str, str] = {
    # Surfaces
    "bg_dark": "#FAFAFA",
    "bg_sidebar": "#F4F4F5",
    "bg_card": "#FFFFFF",
    "bg_card_alt": "#F4F4F5",
    "bg_card_hover": "#E4E4E7",
    "bg_input": "#F4F4F5",
    "bg_selected": "#E4E4E7",
    # Primaire monochrome (Noir sur Blanc)
    "primary": "#09090B",
    "primary_hover": "#27272A",
    "primary_text": "#FFFFFF",
    # Accents sobres
    "accent": "#09090B",
    "accent_hover": "#27272A",
    "accent_light": "#3F3F46",
    # Sémantique monochrome
    "danger": "#09090B",
    "danger_hover": "#27272A",
    "success": "#18181B",
    "success_light": "#09090B",
    "warning": "#52525B",
    "warning_light": "#3F3F46",
    # Texte
    "text_primary": "#09090B",
    "text_secondary": "#52525B",
    "text_muted": "#71717A",
    # Bordures & barres
    "border": "#E4E4E7",
    "border_strong": "#D4D4D8",
    "scrollbar": "#D4D4D8",
    # Utilitaires
    "white": "#FFFFFF",
    "transparent": "transparent",
}

# Dictionnaire muté en place pour garder tous les imports synchronisés
COLORS: Dict[str, str] = dict(DARK_PALETTE)
_CURRENT_THEME: str = "dark"

FONTS = {
    "title": ("Segoe UI", 22, "bold"),
    "heading": ("Segoe UI", 18, "bold"),
    "subheading": ("Segoe UI", 14, "bold"),
    "body": ("Segoe UI", 13),
    "body_bold": ("Segoe UI", 13, "bold"),
    "small": ("Segoe UI", 11),
    "small_bold": ("Segoe UI", 11, "bold"),
    "tiny": ("Segoe UI", 10),
    "mono": ("Consolas", 11),
    "icon_large": ("Segoe UI", 26, "bold"),
    "icon_medium": ("Segoe UI", 18, "bold"),
    "icon_small": ("Segoe UI", 14, "bold"),
}


def get_theme_mode() -> str:
    return _CURRENT_THEME


def load_ui_theme() -> str:
    prefs_path = os.path.join(get_config_dir(), "ui_prefs.json")
    try:
        if os.path.isfile(prefs_path):
            with open(prefs_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            mode = str(data.get("theme", "dark")).lower()
            if mode in ("dark", "light"):
                return mode
    except Exception:
        pass
    return "dark"


def save_ui_theme(mode: str) -> None:
    cfg_dir = get_config_dir()
    prefs_path = os.path.join(cfg_dir, "ui_prefs.json")
    tmp_path = None
    try:
        os.makedirs(cfg_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".ui_prefs-", suffix=".tmp", dir=cfg_dir)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"theme": mode}, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, prefs_path)
    except OSError:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass


def set_theme_mode(mode: str, dpi_scale: float = 1.0) -> str:
    """Bascule entre 'dark' et 'light' monochrome et met à jour COLORS + ttk.Style."""
    global _CURRENT_THEME
    clean = "light" if str(mode).lower() == "light" else "dark"
    _CURRENT_THEME = clean
    palette = LIGHT_PALETTE if clean == "light" else DARK_PALETTE
    COLORS.clear()
    COLORS.update(palette)
    ctk.set_appearance_mode("light" if clean == "light" else "dark")
    apply_treeview_dark_style(dpi_scale)
    return clean


def apply_treeview_dark_style(dpi_scale: float = 1.0) -> ttk.Style:
    """Configure un style ttk monochrome épuré et sans bordure claire autour des tableaux."""
    style = ttk.Style()
    style.theme_use("clam")

    row_h = max(28, round(29 * max(1.0, dpi_scale)))

    style.layout("PCMopping.Treeview", [("PCMopping.Treeview.treearea", {"sticky": "nswe"})])

    style.configure(
        "PCMopping.Treeview",
        background=COLORS["bg_card"],
        foreground=COLORS["text_primary"],
        fieldbackground=COLORS["bg_card"],
        bordercolor=COLORS["bg_card"],
        lightcolor=COLORS["bg_card"],
        darkcolor=COLORS["bg_card"],
        borderwidth=0,
        rowheight=row_h,
        font=("Segoe UI", 10),
    )
    style.map(
        "PCMopping.Treeview",
        background=[("selected", COLORS["bg_selected"])],
        foreground=[("selected", COLORS["text_primary"])],
    )

    style.configure(
        "PCMopping.Treeview.Heading",
        background=COLORS["bg_sidebar"],
        foreground=COLORS["text_secondary"],
        bordercolor=COLORS["border"],
        lightcolor=COLORS["bg_sidebar"],
        darkcolor=COLORS["bg_sidebar"],
        borderwidth=1,
        relief="flat",
        font=("Segoe UI", 10, "bold"),
        padding=(8, 6),
    )
    style.map(
        "PCMopping.Treeview.Heading",
        background=[("active", COLORS["bg_card_hover"])],
        foreground=[("active", COLORS["text_primary"])],
    )

    for orient in ("Vertical", "Horizontal"):
        style.configure(
            f"PCMopping.{orient}.TScrollbar",
            background=COLORS["scrollbar"],
            troughcolor=COLORS["bg_card"],
            bordercolor=COLORS["bg_card"],
            lightcolor=COLORS["scrollbar"],
            darkcolor=COLORS["scrollbar"],
            arrowcolor=COLORS["text_secondary"],
            gripcount=0,
            relief="flat",
        )
        style.map(
            f"PCMopping.{orient}.TScrollbar",
            background=[("active", COLORS["text_muted"])],
        )
    return style


def truncate_middle(text: str, max_len: int = 85) -> str:
    """Tronque proprement une chaîne (ex. chemin long) au milieu pour éviter tout débordement."""
    if not text or len(text) <= max_len:
        return text
    if max_len < 12:
        return text[:max_len]
    head = max_len // 2 - 2
    tail = max_len - head - 3
    return f"{text[:head]}...{text[-tail:]}"


def bind_entry_with_var(
    entry,
    var: tk.StringVar,
    on_change: Optional[Callable[[], None]] = None,
) -> None:
    """
    Synchronise un CTkEntry (sans textvariable pour préserver placeholder_text)
    avec un StringVar dans les deux sens.
    """
    syncing = {"active": False}

    init_val = var.get()
    if init_val:
        entry.insert(0, init_val)

    def _from_entry(_event=None):
        if syncing["active"]:
            return
        syncing["active"] = True
        try:
            cur = entry.get()
            if var.get() != cur:
                var.set(cur)
        finally:
            syncing["active"] = False
        if on_change is not None:
            on_change()

    def _from_var(*_args):
        if syncing["active"] or not entry.winfo_exists():
            return
        syncing["active"] = True
        try:
            target = var.get()
            if entry.get() != target:
                entry.delete(0, "end")
                if target:
                    entry.insert(0, target)
        finally:
            syncing["active"] = False

    entry.bind("<KeyRelease>", _from_entry)
    var.trace_add("write", _from_var)


def attach_tree_scrollbars(
    parent,
    tree: ttk.Treeview,
    padx: tuple = (6, 4),
    pady: tuple = (6, 4),
) -> None:
    """Place un Treeview avec ses barres de défilement verticale et horizontale via grid."""
    vsb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview, style="PCMopping.Vertical.TScrollbar")
    hsb = ttk.Scrollbar(parent, orient="horizontal", command=tree.xview, style="PCMopping.Horizontal.TScrollbar")
    tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tree.grid(row=0, column=0, sticky="nsew", padx=(padx[0], 0), pady=(pady[0], 0))
    vsb.grid(row=0, column=1, sticky="ns", pady=(pady[0], 0), padx=(0, padx[1]))
    hsb.grid(row=1, column=0, sticky="ew", padx=(padx[0], 0), pady=(0, pady[1]))
    parent.grid_rowconfigure(0, weight=1)
    parent.grid_columnconfigure(0, weight=1)


def card_kwargs(radius: int = 12) -> Dict[str, object]:
    return {
        "fg_color": COLORS["bg_card"],
        "corner_radius": radius,
        "border_width": 1,
        "border_color": COLORS["border"],
    }


def primary_btn_kwargs() -> Dict[str, object]:
    return {
        "fg_color": COLORS["primary"],
        "hover_color": COLORS["primary_hover"],
        "text_color": COLORS["primary_text"],
    }


def secondary_btn_kwargs() -> Dict[str, object]:
    return {
        "fg_color": COLORS["bg_input"],
        "hover_color": COLORS["bg_card_hover"],
        "text_color": COLORS["text_primary"],
        "border_width": 1,
        "border_color": COLORS["border_strong"],
    }


def checkbox_kwargs() -> Dict[str, object]:
    return {
        "fg_color": COLORS["primary"],
        "hover_color": COLORS["primary_hover"],
        "checkmark_color": COLORS["primary_text"],
        "border_color": COLORS["border_strong"],
        "text_color": COLORS["text_primary"],
    }


def radio_kwargs() -> Dict[str, object]:
    return {
        "fg_color": COLORS["primary"],
        "hover_color": COLORS["primary_hover"],
        "border_color": COLORS["border_strong"],
        "text_color": COLORS["text_primary"],
    }


def optionmenu_kwargs() -> Dict[str, object]:
    return {
        "fg_color": COLORS["bg_input"],
        "button_color": COLORS["bg_card_hover"],
        "button_hover_color": COLORS["border_strong"],
        "text_color": COLORS["text_primary"],
        "dropdown_fg_color": COLORS["bg_card"],
        "dropdown_hover_color": COLORS["bg_card_hover"],
        "dropdown_text_color": COLORS["text_primary"],
    }

