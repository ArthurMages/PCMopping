"""
PCMopping - Interface graphique complète
Application de revue et nettoyage de fichiers pour Windows.
"""

import csv
import ctypes
import json
import os
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

try:
    import customtkinter as ctk
except ImportError:
    messagebox.showerror(
        "Dépendance manquante",
        "customtkinter n'est pas installé.\n\nExécutez :\n  python -m pip install customtkinter",
    )
    sys.exit(1)

from config import AppConfig
from scanner import (
    CATEGORIES,
    CATEGORY_MAP,
    DetectedFile,
    Scanner,
    empty_recycle_bin,
    get_local_drives,
    get_recycle_bin_info,
    human_size,
)
from theme import COLORS, FONTS, apply_treeview_dark_style

try:
    import psutil

    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    from send2trash import send2trash as _s2t

    HAS_SEND2TRASH = True
except ImportError:
    HAS_SEND2TRASH = False


def resource_path(rel_path: str) -> str:
    """Résout un chemin ressource aussi bien en dev qu'en .exe PyInstaller."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel_path)


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def open_in_explorer(path: str) -> None:
    """Ouvre l'Explorateur Windows en sélectionnant l'élément cible."""
    norm = os.path.normpath(path)
    if os.path.exists(norm):
        subprocess.Popen(["explorer", "/select,", norm])
    else:
        parent = os.path.dirname(norm)
        if os.path.isdir(parent):
            subprocess.Popen(["explorer", parent])


# ╔══════════════════════════════════════════════════════════════╗
# ║  APPLICATION PRINCIPALE                                      ║
# ╚══════════════════════════════════════════════════════════════╝


class PCMoppingApp(ctk.CTk):
    """Fenêtre principale de PCMopping."""

    def __init__(self):
        super().__init__()

        self.title("PCMopping — Revue & Nettoyeur de fichiers")
        self.geometry("1320x820")
        self.minsize(1060, 680)

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.configure(fg_color=COLORS["bg_dark"])
        apply_treeview_dark_style()

        ico = resource_path(os.path.join("assets", "icon.ico"))
        if os.path.exists(ico):
            try:
                self.iconbitmap(ico)
            except Exception:
                pass

        self.config_data = AppConfig.load()
        self.scanner = Scanner()
        self.pending_scan_request: Optional[tuple] = None  # (mode, custom_paths)

        self._build_sidebar()
        self._build_content()
        self.show_page("home")

    # ── Sidebar ──────────────────────────────────────────────

    def _build_sidebar(self):
        self.sidebar = ctk.CTkFrame(self, width=265, corner_radius=0, fg_color=COLORS["bg_sidebar"])
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=22, pady=(24, 10))
        ctk.CTkLabel(brand, text="🧹", font=FONTS["icon_large"]).pack()
        ctk.CTkLabel(brand, text="PCMopping", font=FONTS["heading"], text_color=COLORS["accent"]).pack(pady=(4, 0))
        admin_txt = "Mode Administrateur" if is_admin() else "Mode Standard"
        admin_col = COLORS["success"] if is_admin() else COLORS["text_muted"]
        ctk.CTkLabel(brand, text=f"Revue & Nettoyage • {admin_txt}", font=FONTS["tiny"], text_color=admin_col).pack(pady=(2, 0))

        ctk.CTkFrame(self.sidebar, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=20, pady=12)

        self.nav_buttons: Dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("home", "🏠  Accueil"),
            ("scan", "🔍  Analyser le poste"),
            ("results", "📊  Fichiers détectés"),
            ("settings", "⚙️  Paramètres & Exclusions"),
            ("history", "📜  Historique"),
        ]
        for key, text in nav_items:
            btn = ctk.CTkButton(
                self.sidebar,
                text=text,
                font=FONTS["body_bold"],
                fg_color="transparent",
                text_color=COLORS["text_secondary"],
                hover_color=COLORS["bg_card_hover"],
                anchor="w",
                height=44,
                corner_radius=10,
                command=lambda k=key: self.show_page(k),
            )
            btn.pack(fill="x", padx=14, pady=3)
            self.nav_buttons[key] = btn

        self.sidebar_bottom = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        self.sidebar_bottom.pack(side="bottom", fill="x", padx=18, pady=16)
        self.refresh_sidebar_status()

    def refresh_sidebar_status(self):
        """Met à jour les jauges disques, la corbeille et le badge de résultats."""
        if "results" in self.nav_buttons:
            cnt = len(self.scanner.results)
            label = f"📊  Fichiers ({cnt:,})".replace(",", " ") if cnt else "📊  Fichiers détectés"
            self.nav_buttons["results"].configure(text=label)

        for w in self.sidebar_bottom.winfo_children():
            w.destroy()

        # Corbeille Windows
        rb_size, rb_count = get_recycle_bin_info()
        rb_box = ctk.CTkFrame(self.sidebar_bottom, fg_color=COLORS["bg_card"], corner_radius=10)
        rb_box.pack(fill="x", pady=(0, 10))
        rb_inner = ctk.CTkFrame(rb_box, fg_color="transparent")
        rb_inner.pack(fill="x", padx=10, pady=8)
        ctk.CTkLabel(
            rb_inner,
            text=f"🗑️ Corbeille : {human_size(rb_size)} ({rb_count})",
            font=FONTS["tiny"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        ).pack(side="left", fill="x", expand=True)
        if rb_count > 0 or rb_size > 0:
            ctk.CTkButton(
                rb_inner,
                text="Vider",
                width=52,
                height=24,
                font=FONTS["tiny"],
                fg_color=COLORS["bg_input"],
                hover_color=COLORS["danger"],
                command=self._empty_recycle_bin_action,
            ).pack(side="right")

        # Lecteurs disques
        if HAS_PSUTIL:
            for drv in get_local_drives()[:4]:
                try:
                    disk = psutil.disk_usage(drv)
                    pct = disk.percent
                    bar_color = (
                        COLORS["success"]
                        if pct < 70
                        else (COLORS["warning"] if pct < 90 else COLORS["danger"])
                    )
                    ctk.CTkLabel(
                        self.sidebar_bottom,
                        text=f"💿 {drv}  •  {human_size(disk.free)} libre",
                        font=FONTS["tiny"],
                        text_color=COLORS["text_muted"],
                    ).pack(anchor="w", pady=(4, 2))
                    bar = ctk.CTkProgressBar(
                        self.sidebar_bottom,
                        progress_color=bar_color,
                        fg_color=COLORS["bg_card"],
                        height=7,
                    )
                    bar.pack(fill="x", pady=(0, 2))
                    bar.set(pct / 100.0)
                except Exception:
                    pass

    def _empty_recycle_bin_action(self):
        if messagebox.askyesno("Vider la Corbeille", "Voulez-vous vider définitivement la Corbeille Windows ?"):
            empty_recycle_bin()
            self.refresh_sidebar_status()

    # ── Navigation ───────────────────────────────────────────

    def _build_content(self):
        self.content = ctk.CTkFrame(self, fg_color=COLORS["bg_dark"], corner_radius=0)
        self.content.pack(side="right", fill="both", expand=True)

    def _clear_content(self):
        for w in self.content.winfo_children():
            w.destroy()

    def _set_active_nav(self, key: str):
        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(fg_color=COLORS["bg_card"], text_color=COLORS["accent"])
            else:
                btn.configure(fg_color="transparent", text_color=COLORS["text_secondary"])

    def show_page(self, name: str):
        self._clear_content()
        self._set_active_nav(name)
        self.refresh_sidebar_status()
        page_map = {
            "home": HomePage,
            "scan": ScanPage,
            "results": ResultsPage,
            "settings": SettingsPage,
            "history": HistoryPage,
        }
        page_cls = page_map.get(name, HomePage)
        page_cls(self.content, self).pack(fill="both", expand=True)

    def launch_scan_mode(self, mode: str, custom_paths: Optional[List[str]] = None):
        self.pending_scan_request = (mode, custom_paths or [])
        self.show_page("scan")


# ╔══════════════════════════════════════════════════════════════╗
# ║  PAGE ACCUEIL                                                ║
# ╚══════════════════════════════════════════════════════════════╝


class HomePage(ctk.CTkFrame):

    def __init__(self, parent, app: PCMoppingApp):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._build()

    def _build(self):
        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=28, pady=18)

        ctk.CTkLabel(
            scroll,
            text="🧹 Tableau de bord PCMopping",
            font=FONTS["title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(6, 4))
        ctk.CTkLabel(
            scroll,
            text="Inspectez l'ensemble de votre poste pour repérer les fichiers fantômes, inutilisés, temporaires et doublons.",
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(0, 20))

        # KPI Cards
        kpi = ctk.CTkFrame(scroll, fg_color="transparent")
        kpi.pack(fill="x", pady=(0, 22))
        kpi.columnconfigure((0, 1, 2, 3), weight=1)

        total_free = 0
        main_pct = "N/A"
        if HAS_PSUTIL:
            for idx, drv in enumerate(get_local_drives()):
                try:
                    u = psutil.disk_usage(drv)
                    total_free += u.free
                    if idx == 0:
                        main_pct = f"{u.percent} %"
                except Exception:
                    pass

        rb_sz, rb_cnt = get_recycle_bin_info()
        detected_cnt = len(self.app.scanner.results)
        detected_txt = (
            f"{detected_cnt:,} ({human_size(self.app.scanner.total_size)})".replace(",", " ")
            if detected_cnt
            else "Aucune"
        )

        cards = [
            ("💾", human_size(total_free) if total_free else "N/A", "Espace libre total", COLORS["success"]),
            ("📊", main_pct, "Occupation disque C:", COLORS["warning"]),
            ("🗑️", human_size(rb_sz), f"Corbeille ({rb_cnt} élém.)", COLORS["purple"]),
            ("🔍", detected_txt, "Dernière détection", COLORS["accent"]),
        ]
        for idx, (icon, val, lbl, col) in enumerate(cards):
            card = ctk.CTkFrame(kpi, fg_color=COLORS["bg_card"], corner_radius=14, height=118)
            card.grid(row=0, column=idx, padx=6, sticky="nsew")
            card.grid_propagate(False)
            inner = ctk.CTkFrame(card, fg_color="transparent")
            inner.place(relx=0.5, rely=0.5, anchor="center")
            ctk.CTkLabel(inner, text=icon, font=FONTS["icon_medium"]).pack()
            ctk.CTkLabel(inner, text=val, font=FONTS["subheading"], text_color=col).pack(pady=(4, 2))
            ctk.CTkLabel(inner, text=lbl, font=FONTS["tiny"], text_color=COLORS["text_muted"]).pack()

        # Modes de scan
        ctk.CTkLabel(
            scroll,
            text="🚀 Choisir un mode d'analyse",
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(6, 10))

        modes_grid = ctk.CTkFrame(scroll, fg_color="transparent")
        modes_grid.pack(fill="x", pady=(0, 20))
        modes_grid.columnconfigure((0, 1), weight=1)

        mode_specs = [
            (
                "⚡ Analyse Rapide (Système & Caches)",
                "Nettoie Temp, caches navigateurs (tous profils), journaux, dumps, caches paquets et raccourcis fantômes.",
                COLORS["accent"],
                lambda: self.app.launch_scan_mode("quick"),
            ),
            (
                "👤 Profil Utilisateur Complet",
                "Inspecte tout votre profil (Bureau, Téléchargements, Documents…) : fantômes, inutilisés, doublons, gros fichiers.",
                COLORS["success"],
                lambda: self.app.launch_scan_mode("user_profile"),
            ),
            (
                "🖥️ Analyse Complète du Poste (Tous les disques)",
                "Passe en revue tous les lecteurs locaux du poste avec garde-fous Windows, détection doublons & fichiers dormants.",
                COLORS["purple"],
                lambda: self.app.launch_scan_mode("full"),
            ),
            (
                "📂 Analyser un dossier spécifique…",
                "Sélectionnez un lecteur ou un répertoire précis pour lister tous ses fichiers fantômes, inutilisés et doublons.",
                COLORS["bg_input"],
                self._pick_custom_folder,
            ),
        ]

        for idx, (title, desc, btn_color, cmd) in enumerate(mode_specs):
            r, c = divmod(idx, 2)
            box = ctk.CTkFrame(modes_grid, fg_color=COLORS["bg_card"], corner_radius=14)
            box.grid(row=r, column=c, padx=6, pady=6, sticky="nsew")
            inner = ctk.CTkFrame(box, fg_color="transparent")
            inner.pack(fill="both", expand=True, padx=18, pady=16)
            ctk.CTkLabel(inner, text=title, font=FONTS["body_bold"], text_color=COLORS["text_primary"], anchor="w").pack(anchor="w")
            ctk.CTkLabel(inner, text=desc, font=FONTS["small"], text_color=COLORS["text_secondary"], wraplength=440, justify="left", anchor="w").pack(anchor="w", pady=(6, 12))
            ctk.CTkButton(
                inner,
                text="Lancer →",
                font=FONTS["small_bold"],
                fg_color=btn_color,
                hover_color=COLORS["accent_hover"],
                height=36,
                width=140,
                corner_radius=8,
                command=cmd,
            ).pack(anchor="w")

        # Aperçu des 18 catégories
        ctk.CTkLabel(
            scroll,
            text=f"📁 Catégories détectées ({len(CATEGORIES)})",
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(8, 8))

        risk_meta = {
            "low": ("✅ Sans risque", COLORS["success"]),
            "medium": ("⚠️ Modéré", COLORS["warning"]),
            "high": ("🔴 À vérifier", COLORS["danger"]),
        }

        for cat in CATEGORIES:
            row = ctk.CTkFrame(scroll, fg_color=COLORS["bg_card"], corner_radius=10, height=44)
            row.pack(fill="x", pady=2)
            row.pack_propagate(False)
            inner = ctk.CTkFrame(row, fg_color="transparent")
            inner.pack(fill="both", expand=True, padx=14)
            enabled = self.app.config_data.is_category_enabled(cat.id)
            state_col = COLORS["text_primary"] if enabled else COLORS["text_muted"]
            ctk.CTkLabel(inner, text=f"{cat.icon}  {cat.name}", font=FONTS["body_bold"], text_color=state_col, width=280, anchor="w").pack(side="left")
            ctk.CTkLabel(inner, text=cat.description, font=FONTS["small"], text_color=COLORS["text_secondary"], anchor="w").pack(side="left", fill="x", expand=True, padx=10)
            r_lbl, r_col = risk_meta[cat.risk]
            ctk.CTkLabel(inner, text=r_lbl if enabled else "Désactivée", font=FONTS["tiny"], text_color=r_col if enabled else COLORS["text_muted"]).pack(side="right")

    def _pick_custom_folder(self):
        folder = filedialog.askdirectory(title="Choisir un dossier ou lecteur à analyser")
        if folder:
            self.app.launch_scan_mode("custom", [folder])


# ╔══════════════════════════════════════════════════════════════╗
# ║  PAGE ANALYSE (SCAN)                                         ║
# ╚══════════════════════════════════════════════════════════════╝


class ScanPage(ctk.CTkFrame):

    def __init__(self, parent, app: PCMoppingApp):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.start_time: float = 0.0
        self._dots = 0
        self.selected_mode = ctk.StringVar(value="quick")
        self.custom_folder_var = ctk.StringVar(value="")
        self._build()

        if app.scanner.is_scanning:
            self.start_time = time.time()
            self._set_running_ui(True)
            self._poll()
            self._animate_dots()
        elif app.pending_scan_request is not None:
            mode, paths = app.pending_scan_request
            app.pending_scan_request = None
            self.selected_mode.set(mode)
            if paths:
                self.custom_folder_var.set(paths[0])
            self.after(200, lambda: self._start_scan(mode, paths))

    def _build(self):
        container = ctk.CTkFrame(self, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=32, pady=24)

        # Barre de configuration rapide du scan
        top_card = ctk.CTkFrame(container, fg_color=COLORS["bg_card"], corner_radius=14)
        top_card.pack(fill="x", pady=(0, 22))
        ti = ctk.CTkFrame(top_card, fg_color="transparent")
        ti.pack(fill="x", padx=20, pady=16)

        ctk.CTkLabel(ti, text="🔍 Configuration de l'analyse", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(0, 10))

        mode_row = ctk.CTkFrame(ti, fg_color="transparent")
        mode_row.pack(fill="x", pady=(0, 10))

        for m_val, m_lbl in [
            ("quick", "⚡ Rapide (Système)"),
            ("user_profile", "👤 Profil Utilisateur"),
            ("full", "🖥️ Poste Complet (Disques)"),
            ("custom", "📂 Dossier choisi"),
        ]:
            ctk.CTkRadioButton(
                mode_row,
                text=m_lbl,
                variable=self.selected_mode,
                value=m_val,
                font=FONTS["body"],
                fg_color=COLORS["accent"],
                command=self._on_mode_change,
            ).pack(side="left", padx=(0, 18))

        self.custom_row = ctk.CTkFrame(ti, fg_color="transparent")
        self.custom_entry = ctk.CTkEntry(
            self.custom_row,
            textvariable=self.custom_folder_var,
            placeholder_text="Sélectionnez un dossier ou un lecteur (ex: D:\\Projets)…",
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            height=36,
        )
        self.custom_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        ctk.CTkButton(
            self.custom_row,
            text="Parcourir…",
            width=110,
            height=36,
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["bg_card_hover"],
            command=self._browse_folder,
        ).pack(side="right")

        btn_row = ctk.CTkFrame(ti, fg_color="transparent")
        btn_row.pack(fill="x", pady=(6, 0))
        self.start_btn = ctk.CTkButton(
            btn_row,
            text="🚀  Lancer l'analyse",
            font=FONTS["body_bold"],
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            height=42,
            width=220,
            corner_radius=10,
            command=self._trigger_manual_scan,
        )
        self.start_btn.pack(side="left")

        cfg = self.app.config_data
        ctk.CTkLabel(
            btn_row,
            text=f"Seuils actifs : Inutilisés ≥ {cfg.unused_days} j  •  Gros fichiers ≥ {cfg.large_file_mb} Mo  •  Doublons : {'Oui' if cfg.detect_duplicates else 'Non'}",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
        ).pack(side="left", padx=18)

        # Zone centrale de progression
        center = ctk.CTkFrame(container, fg_color=COLORS["bg_card"], corner_radius=16)
        center.pack(fill="both", expand=True)

        inner = ctk.CTkFrame(center, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center", relwidth=0.85)

        self.scan_icon = ctk.CTkLabel(inner, text="🔍", font=FONTS["icon_large"])
        self.scan_icon.pack(pady=(0, 8))

        self.title_label = ctk.CTkLabel(inner, text="Prêt à analyser votre poste", font=FONTS["heading"], text_color=COLORS["text_primary"])
        self.title_label.pack(pady=(0, 4))

        self.phase_label = ctk.CTkLabel(inner, text="Sélectionnez un mode ci-dessus puis lancez l'analyse.", font=FONTS["body"], text_color=COLORS["text_secondary"])
        self.phase_label.pack(pady=(0, 18))

        self.progress_bar = ctk.CTkProgressBar(inner, width=560, height=12, progress_color=COLORS["accent"], fg_color=COLORS["bg_dark"], corner_radius=6)
        self.progress_bar.pack(pady=(0, 6))
        self.progress_bar.set(0)

        self.progress_pct = ctk.CTkLabel(inner, text="0 %", font=FONTS["body_bold"], text_color=COLORS["accent"])
        self.progress_pct.pack(pady=(0, 10))

        self.file_label = ctk.CTkLabel(inner, text="", font=FONTS["small"], text_color=COLORS["text_muted"], wraplength=680)
        self.file_label.pack(pady=(0, 18))

        # 4 compteurs temps réel
        stats = ctk.CTkFrame(inner, fg_color=COLORS["bg_dark"], corner_radius=14)
        stats.pack(fill="x", pady=(0, 18))
        si = ctk.CTkFrame(stats, fg_color="transparent")
        si.pack(fill="x", padx=20, pady=16)
        si.columnconfigure((0, 1, 2, 3), weight=1)

        self.lbl_traversed = ctk.CTkLabel(si, text="0", font=FONTS["subheading"], text_color=COLORS["text_primary"])
        self.lbl_traversed.grid(row=0, column=0)
        ctk.CTkLabel(si, text="Fichiers inspectés", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=0)

        self.lbl_detected = ctk.CTkLabel(si, text="0", font=FONTS["subheading"], text_color=COLORS["accent"])
        self.lbl_detected.grid(row=0, column=1)
        ctk.CTkLabel(si, text="Fichiers détectés", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=1)

        self.lbl_space = ctk.CTkLabel(si, text="0 o", font=FONTS["subheading"], text_color=COLORS["success"])
        self.lbl_space.grid(row=0, column=2)
        ctk.CTkLabel(si, text="Espace récupérable", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=2)

        self.lbl_time = ctk.CTkLabel(si, text="00:00", font=FONTS["subheading"], text_color=COLORS["warning"])
        self.lbl_time.grid(row=0, column=3)
        ctk.CTkLabel(si, text="Temps écoulé", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=3)

        self.perm_label = ctk.CTkLabel(inner, text="", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.perm_label.pack(pady=(0, 10))

        self.action_btn = ctk.CTkButton(
            inner,
            text="📊  Voir les résultats actuels",
            font=FONTS["body_bold"],
            fg_color=COLORS["bg_input"],
            hover_color=COLORS["bg_card_hover"],
            height=44,
            width=300,
            corner_radius=10,
            command=lambda: self.app.show_page("results"),
        )
        self.action_btn.pack()

    def _on_mode_change(self):
        if self.selected_mode.get() == "custom":
            self.custom_row.pack(fill="x", pady=(0, 8))
        else:
            self.custom_row.pack_forget()

    def _browse_folder(self):
        folder = filedialog.askdirectory(title="Sélectionner un dossier à analyser")
        if folder:
            self.custom_folder_var.set(folder)

    def _trigger_manual_scan(self):
        mode = self.selected_mode.get()
        paths = []
        if mode == "custom":
            p = self.custom_folder_var.get().strip()
            if not p or not os.path.exists(p):
                self._browse_folder()
                p = self.custom_folder_var.get().strip()
                if not p or not os.path.exists(p):
                    return
            paths = [p]
        self._start_scan(mode, paths)

    def _start_scan(self, mode: str, custom_paths: List[str]):
        self._on_mode_change()
        self.start_time = time.time()
        self._set_running_ui(True)
        self.app.scanner.start_scan(mode=mode, custom_paths=custom_paths, config=self.app.config_data)
        self._poll()
        self._animate_dots()

    def _set_running_ui(self, running: bool):
        if running:
            self.start_btn.configure(state="disabled")
            self.scan_icon.configure(text="🔍")
            self.action_btn.configure(
                text="⏹  Annuler l'analyse",
                fg_color=COLORS["bg_input"],
                hover_color=COLORS["danger"],
                text_color=COLORS["text_primary"],
                command=self.app.scanner.cancel,
            )
        else:
            self.start_btn.configure(state="normal")

    def _animate_dots(self):
        if not self.winfo_exists() or not self.app.scanner.is_scanning:
            return
        self._dots = (self._dots + 1) % 4
        self.title_label.configure(text="Analyse en cours" + "." * self._dots)
        self.after(450, self._animate_dots)

    def _poll(self):
        if not self.winfo_exists():
            return
        sc = self.app.scanner

        self.lbl_traversed.configure(text=f"{sc.files_traversed:,}".replace(",", " "))
        self.lbl_detected.configure(text=f"{sc.files_detected:,}".replace(",", " "))
        self.lbl_space.configure(text=human_size(sc.total_size))

        elapsed = int(time.time() - self.start_time) if self.start_time else 0
        m, s = divmod(elapsed, 60)
        self.lbl_time.configure(text=f"{m:02d}:{s:02d}")

        self.phase_label.configure(text=sc.phase_label)
        p = min(max(sc.progress, 0.0), 1.0)
        self.progress_bar.set(p)
        self.progress_pct.configure(text=f"{int(p * 100)} %")

        if sc.current_file:
            path = sc.current_file
            if len(path) > 85:
                path = "…" + path[-82:]
            self.file_label.configure(text=path)

        if sc.permission_skipped > 0:
            self.perm_label.configure(
                text=f"🔒 {sc.permission_skipped} dossiers/fichiers système protégés ignorés"
            )

        if sc.is_scanning:
            self.after(90, self._poll)
        else:
            self._on_complete()

    def _on_complete(self):
        sc = self.app.scanner
        self._set_running_ui(False)
        self.app.refresh_sidebar_status()

        if sc.was_cancelled:
            self.title_label.configure(text="⚠️ Analyse interrompue")
            self.scan_icon.configure(text="⚠️")
        else:
            self.title_label.configure(text=f"Analyse terminée en {sc.duration_sec} s !")
            self.scan_icon.configure(text="✅")

        self.progress_bar.set(1.0)
        self.progress_pct.configure(text="100 %")
        self.file_label.configure(text="")

        total = len(sc.results)
        self.lbl_traversed.configure(text=f"{sc.files_traversed:,}".replace(",", " "))
        self.lbl_detected.configure(text=f"{total:,}".replace(",", " "))
        self.lbl_space.configure(text=human_size(sc.total_size))

        self.action_btn.configure(
            text=f"📊  Examiner les {total:,} fichiers détectés".replace(",", " "),
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            text_color=COLORS["white"],
            command=lambda: self.app.show_page("results"),
        )


# ╔══════════════════════════════════════════════════════════════╗
# ║  PAGE RÉSULTATS — EXPLORATEUR COMPLET & SÉLECTION            ║
# ╚══════════════════════════════════════════════════════════════╝


class ResultsPage(ctk.CTkFrame):
    """Affiche TOUS les fichiers détectés avec recherche, filtres, tri, inspection et suppression individuelle."""

    def __init__(self, parent, app: PCMoppingApp):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.filtered_items: List[DetectedFile] = []
        self.iid_to_item: Dict[str, DetectedFile] = {}
        self.page_index = 0
        self.page_size = 1000
        self.sort_col = "size"
        self.sort_desc = True
        self._search_after_id = None

        self.search_var = ctk.StringVar(value="")
        self.cat_filter_var = ctk.StringVar(value="Toutes les catégories")
        self.risk_filter_var = ctk.StringVar(value="Tous les risques")
        self.size_filter_var = ctk.StringVar(value="Toutes tailles")
        self.page_size_var = ctk.StringVar(value="1 000 / page")

        if not app.scanner.results:
            self._show_empty()
        else:
            self._build()
            self._apply_filters()

    def _show_empty(self):
        c = ctk.CTkFrame(self, fg_color="transparent")
        c.place(relx=0.5, rely=0.45, anchor="center")
        ctk.CTkLabel(c, text="📭", font=FONTS["icon_large"]).pack()
        ctk.CTkLabel(c, text="Aucun fichier détecté pour l'instant", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(pady=(12, 5))
        ctk.CTkLabel(c, text="Lancez une analyse pour inspecter votre poste et lister les fichiers inutiles ou fantômes.", font=FONTS["body"], text_color=COLORS["text_secondary"]).pack()
        ctk.CTkButton(
            c,
            text="🔍  Aller à l'analyse",
            font=FONTS["body_bold"],
            fg_color=COLORS["accent"],
            hover_color=COLORS["accent_hover"],
            height=44,
            corner_radius=10,
            command=lambda: self.app.show_page("scan"),
        ).pack(pady=20)

    def _build(self):
        # ── En-tête ──
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=24, pady=(16, 8))

        title_row = ctk.CTkFrame(header, fg_color="transparent")
        title_row.pack(fill="x")

        total = len(self.app.scanner.results)
        size_txt = human_size(self.app.scanner.total_size)
        trav_txt = f"{self.app.scanner.files_traversed:,}".replace(",", " ")

        left_h = ctk.CTkFrame(title_row, fg_color="transparent")
        left_h.pack(side="left")
        ctk.CTkLabel(left_h, text="📊 Explorateur des fichiers détectés", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w")
        self.header_sub = ctk.CTkLabel(
            left_h,
            text=f"{total:,} éléments détectés  •  {size_txt} récupérables  •  {trav_txt} fichiers inspectés".replace(",", " "),
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        )
        self.header_sub.pack(anchor="w")

        right_h = ctk.CTkFrame(title_row, fg_color="transparent")
        right_h.pack(side="right")
        ctk.CTkButton(right_h, text="📤 Export CSV", width=110, height=34, font=FONTS["small"], fg_color=COLORS["bg_card"], hover_color=COLORS["bg_card_hover"], command=lambda: self._export("csv")).pack(side="left", padx=3)
        ctk.CTkButton(right_h, text="📤 Export JSON", width=115, height=34, font=FONTS["small"], fg_color=COLORS["bg_card"], hover_color=COLORS["bg_card_hover"], command=lambda: self._export("json")).pack(side="left", padx=3)
        ctk.CTkButton(right_h, text="🔄 Re-scanner", width=115, height=34, font=FONTS["small"], fg_color=COLORS["bg_card"], hover_color=COLORS["bg_card_hover"], command=lambda: self.app.show_page("scan")).pack(side="left", padx=3)

        # ── Ruban résumé par catégorie (cliquable pour filtrer) ──
        cats_strip = ctk.CTkScrollableFrame(self, orientation="horizontal", height=62, fg_color="transparent")
        cats_strip.pack(fill="x", padx=24, pady=(2, 6))

        stats = self.app.scanner.get_category_stats()
        self.cat_option_map: Dict[str, Optional[str]] = {"Toutes les catégories": None}
        cat_options = ["Toutes les catégories"]

        all_btn = ctk.CTkButton(
            cats_strip,
            text=f"🌐 Tout ({total:,})".replace(",", " "),
            height=42,
            corner_radius=10,
            font=FONTS["small_bold"],
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["bg_card_hover"],
            command=lambda: self._quick_cat_filter("Toutes les catégories"),
        )
        all_btn.pack(side="left", padx=(0, 6))

        for st in stats:
            opt_lbl = f"{st['icon']} {st['name']} ({st['count']} • {st['size_human']})"
            cat_options.append(opt_lbl)
            self.cat_option_map[opt_lbl] = st["id"]
            ctk.CTkButton(
                cats_strip,
                text=f"{st['icon']} {st['name']}\n{st['count']} • {st['size_human']}",
                height=44,
                corner_radius=10,
                font=FONTS["tiny"],
                fg_color=COLORS["bg_card"],
                hover_color=COLORS["bg_card_hover"],
                command=lambda lbl=opt_lbl: self._quick_cat_filter(lbl),
            ).pack(side="left", padx=4)

        # ── Barre de filtres & presets de sélection ──
        toolbar = ctk.CTkFrame(self, fg_color=COLORS["bg_card"], corner_radius=12)
        toolbar.pack(fill="x", padx=24, pady=(0, 8))

        row1 = ctk.CTkFrame(toolbar, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(10, 6))

        search_entry = ctk.CTkEntry(
            row1,
            textvariable=self.search_var,
            placeholder_text="🔎 Rechercher par nom, chemin ou raison…",
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            height=34,
            width=280,
        )
        search_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        search_entry.bind("<KeyRelease>", self._on_search_key)

        ctk.CTkOptionMenu(
            row1,
            variable=self.cat_filter_var,
            values=cat_options,
            width=230,
            height=34,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_card_hover"],
            command=lambda _: self._apply_filters(),
        ).pack(side="left", padx=4)

        ctk.CTkOptionMenu(
            row1,
            variable=self.risk_filter_var,
            values=["Tous les risques", "✅ Sans risque", "⚠️ Modéré", "🔴 À vérifier"],
            width=150,
            height=34,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_card_hover"],
            command=lambda _: self._apply_filters(),
        ).pack(side="left", padx=4)

        ctk.CTkOptionMenu(
            row1,
            variable=self.size_filter_var,
            values=["Toutes tailles", "≥ 100 Ko", "≥ 1 Mo", "≥ 10 Mo", "≥ 100 Mo"],
            width=135,
            height=34,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_card_hover"],
            command=lambda _: self._apply_filters(),
        ).pack(side="left", padx=(4, 0))

        row2 = ctk.CTkFrame(toolbar, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(0, 10))

        ctk.CTkButton(row2, text="✅ Cocher Sans risque", height=30, width=155, font=FONTS["tiny"], fg_color=COLORS["bg_input"], hover_color=COLORS["success"], command=self._select_safe_only).pack(side="left", padx=(0, 5))
        ctk.CTkButton(row2, text="☑️ Tout cocher (filtrés)", height=30, width=155, font=FONTS["tiny"], fg_color=COLORS["bg_input"], hover_color=COLORS["accent"], command=self._select_filtered).pack(side="left", padx=5)
        ctk.CTkButton(row2, text="☐ Tout décocher (filtrés)", height=30, width=165, font=FONTS["tiny"], fg_color=COLORS["bg_input"], hover_color=COLORS["bg_card_hover"], command=self._deselect_filtered).pack(side="left", padx=5)
        ctk.CTkButton(row2, text="🔄 Inverser", height=30, width=95, font=FONTS["tiny"], fg_color=COLORS["bg_input"], hover_color=COLORS["bg_card_hover"], command=self._invert_filtered).pack(side="left", padx=5)

        # Contrôles de pagination à droite
        pag = ctk.CTkFrame(row2, fg_color="transparent")
        pag.pack(side="right")
        ctk.CTkOptionMenu(
            pag,
            variable=self.page_size_var,
            values=["500 / page", "1 000 / page", "5 000 / page", "Tout afficher"],
            width=125,
            height=28,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["bg_card_hover"],
            command=self._on_page_size_change,
        ).pack(side="left", padx=(0, 8))
        self.prev_btn = ctk.CTkButton(pag, text="◀", width=32, height=28, fg_color=COLORS["bg_input"], command=self._prev_page)
        self.prev_btn.pack(side="left", padx=2)
        self.page_lbl = ctk.CTkLabel(pag, text="Page 1/1", font=FONTS["tiny"], text_color=COLORS["text_secondary"], width=95)
        self.page_lbl.pack(side="left", padx=4)
        self.next_btn = ctk.CTkButton(pag, text="▶", width=32, height=28, fg_color=COLORS["bg_input"], command=self._next_page)
        self.next_btn.pack(side="left", padx=2)

        # ── Tableau haute performance (ttk.Treeview) ──
        table_wrap = ctk.CTkFrame(self, fg_color=COLORS["bg_card"], corner_radius=12)
        table_wrap.pack(fill="both", expand=True, padx=24, pady=(0, 8))

        cols = ("sel", "name", "category", "size", "modified", "risk", "reason", "path")
        self.tree = ttk.Treeview(
            table_wrap,
            columns=cols,
            show="headings",
            style="PCMopping.Treeview",
            selectmode="extended",
        )

        headings = [
            ("sel", "☑", 46, "center"),
            ("name", "Nom", 200, "w"),
            ("category", "Catégorie", 185, "w"),
            ("size", "Taille", 95, "e"),
            ("modified", "Modifié", 125, "center"),
            ("risk", "Risque", 92, "center"),
            ("reason", "Raison de détection", 250, "w"),
            ("path", "Chemin complet", 380, "w"),
        ]
        for cid, title, w, anchor in headings:
            self.tree.heading(cid, text=title, command=lambda c=cid: self._sort_by(c))
            self.tree.column(cid, width=w, minwidth=40, anchor=anchor, stretch=(cid == "path"))

        self.tree.tag_configure("low", foreground=COLORS["text_primary"])
        self.tree.tag_configure("medium", foreground=COLORS["warning_light"])
        self.tree.tag_configure("high", foreground="#FCA5A5")

        vsb = ttk.Scrollbar(table_wrap, orient="vertical", command=self.tree.yview, style="PCMopping.Vertical.TScrollbar")
        hsb = ttk.Scrollbar(table_wrap, orient="horizontal", command=self.tree.xview, style="PCMopping.Horizontal.TScrollbar")
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=(6, 0))
        vsb.grid(row=0, column=1, sticky="ns", pady=(6, 0), padx=(0, 4))
        hsb.grid(row=1, column=0, sticky="ew", padx=(6, 0), pady=(0, 4))
        table_wrap.grid_rowconfigure(0, weight=1)
        table_wrap.grid_columnconfigure(0, weight=1)

        # Bindings souris & clavier
        self.tree.bind("<Button-1>", self._on_tree_click)
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<space>", self._on_space_toggle)

        # Menu contextuel
        self.ctx_menu = tk.Menu(self, tearoff=0, bg=COLORS["bg_sidebar"], fg=COLORS["text_primary"], activebackground=COLORS["accent"], activeforeground=COLORS["white"])
        self.ctx_menu.add_command(label="☑ Cocher / Décocher la sélection", command=self._toggle_highlighted_rows)
        self.ctx_menu.add_command(label="📂 Ouvrir dans l'Explorateur", command=self._open_focused_in_explorer)
        self.ctx_menu.add_command(label="📋 Copier le chemin", command=self._copy_focused_path)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="🛡️ Ajouter aux exclusions (liste blanche)", command=self._exclude_focused)
        self.ctx_menu.add_command(label="🗑️ Supprimer cet élément uniquement", command=self._delete_focused_only)

        # ── Inspecteur rapide ──
        self.inspector = ctk.CTkFrame(self, fg_color=COLORS["bg_card"], corner_radius=10, height=58)
        self.inspector.pack(fill="x", padx=24, pady=(0, 8))
        self.inspector.pack_propagate(False)
        insp_inner = ctk.CTkFrame(self.inspector, fg_color="transparent")
        insp_inner.pack(fill="both", expand=True, padx=14, pady=6)

        self.inspector_lbl = ctk.CTkLabel(
            insp_inner,
            text="💡 Cliquez sur la colonne ☑ (ou Espace) pour cocher/décocher individuellement un fichier. Double-clic pour ouvrir son dossier.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.inspector_lbl.pack(side="left", fill="x", expand=True)

        self.open_btn = ctk.CTkButton(insp_inner, text="📂 Ouvrir", width=90, height=30, font=FONTS["tiny"], fg_color=COLORS["bg_input"], state="disabled", command=self._open_focused_in_explorer)
        self.open_btn.pack(side="right", padx=(6, 0))
        self.excl_btn = ctk.CTkButton(insp_inner, text="🛡️ Exclure", width=90, height=30, font=FONTS["tiny"], fg_color=COLORS["bg_input"], state="disabled", command=self._exclude_focused)
        self.excl_btn.pack(side="right", padx=6)

        # ── Barre d'action inférieure ──
        action_bar = ctk.CTkFrame(self, fg_color=COLORS["bg_sidebar"], height=66, corner_radius=0)
        action_bar.pack(fill="x", side="bottom")
        action_bar.pack_propagate(False)
        ab = ctk.CTkFrame(action_bar, fg_color="transparent")
        ab.pack(fill="both", expand=True, padx=24)

        self.selected_label = ctk.CTkLabel(ab, text="", font=FONTS["body_bold"], text_color=COLORS["text_primary"])
        self.selected_label.pack(side="left", pady=14)

        self.clean_btn = ctk.CTkButton(
            ab,
            text="🗑️  Supprimer la sélection",
            font=FONTS["body_bold"],
            fg_color=COLORS["danger"],
            hover_color=COLORS["danger_hover"],
            height=42,
            width=300,
            corner_radius=10,
            command=self._ask_clean,
        )
        self.clean_btn.pack(side="right", pady=12)

    # ── Filtrage, tri & pagination ───────────────────────────

    def _quick_cat_filter(self, opt_lbl: str):
        self.cat_filter_var.set(opt_lbl)
        self._apply_filters()

    def _on_search_key(self, _event=None):
        if self._search_after_id is not None:
            self.after_cancel(self._search_after_id)
        self._search_after_id = self.after(150, self._apply_filters)

    def _on_page_size_change(self, val: str):
        mapping = {"500 / page": 500, "1 000 / page": 1000, "5 000 / page": 5000, "Tout afficher": 10_000_000}
        self.page_size = mapping.get(val, 1000)
        self.page_index = 0
        self._render_table()

    def _prev_page(self):
        if self.page_index > 0:
            self.page_index -= 1
            self._render_table()

    def _next_page(self):
        total_pages = max(1, (len(self.filtered_items) + self.page_size - 1) // self.page_size)
        if self.page_index + 1 < total_pages:
            self.page_index += 1
            self._render_table()

    def _apply_filters(self):
        q = self.search_var.get().strip().lower()
        cat_id = self.cat_option_map.get(self.cat_filter_var.get())
        risk_map = {"✅ Sans risque": "low", "⚠️ Modéré": "medium", "🔴 À vérifier": "high"}
        risk_val = risk_map.get(self.risk_filter_var.get())
        size_map = {
            "≥ 100 Ko": 100 * 1024,
            "≥ 1 Mo": 1024 * 1024,
            "≥ 10 Mo": 10 * 1024 * 1024,
            "≥ 100 Mo": 100 * 1024 * 1024,
        }
        min_sz = size_map.get(self.size_filter_var.get(), 0)

        items = []
        for f in self.app.scanner.results:
            if cat_id and f.category_id != cat_id:
                continue
            if risk_val and f.risk != risk_val:
                continue
            if min_sz and f.size < min_sz:
                continue
            if q and (q not in f.path.lower() and q not in f.reason.lower() and q not in f.category_name.lower()):
                continue
            items.append(f)

        self.filtered_items = items
        self.page_index = 0
        self._sort_filtered()
        self._render_table()
        self._update_selection_summary()

    def _sort_by(self, col: str):
        if self.sort_col == col:
            self.sort_desc = not self.sort_desc
        else:
            self.sort_col = col
            self.sort_desc = col in ("size", "modified", "sel")
        self._sort_filtered()
        self._render_table()

    def _sort_filtered(self):
        key_funcs = {
            "sel": lambda f: f.selected,
            "name": lambda f: f.filename.lower(),
            "category": lambda f: f.category_name.lower(),
            "size": lambda f: f.size,
            "modified": lambda f: f.modified,
            "risk": lambda f: {"low": 0, "medium": 1, "high": 2}.get(f.risk, 9),
            "reason": lambda f: f.reason.lower(),
            "path": lambda f: f.path.lower(),
        }
        kf = key_funcs.get(self.sort_col, lambda f: f.size)
        self.filtered_items.sort(key=kf, reverse=self.sort_desc)

    def _render_table(self):
        self.tree.delete(*self.tree.get_children())
        self.iid_to_item.clear()

        total = len(self.filtered_items)
        total_pages = max(1, (total + self.page_size - 1) // self.page_size)
        if self.page_index >= total_pages:
            self.page_index = max(0, total_pages - 1)

        start = self.page_index * self.page_size
        end = min(total, start + self.page_size)
        slice_items = self.filtered_items[start:end]

        risk_labels = {"low": "✅ Faible", "medium": "⚠️ Modéré", "high": "🔴 Vérifier"}

        for idx, f in enumerate(slice_items):
            iid = str(idx)
            self.iid_to_item[iid] = f
            chk = "☑" if f.selected else "☐"
            self.tree.insert(
                "",
                "end",
                iid=iid,
                values=(
                    chk,
                    f.filename,
                    f"{f.category_icon} {f.category_name}",
                    f.size_human,
                    f.modified_date,
                    risk_labels.get(f.risk, f.risk),
                    f.reason,
                    f.path,
                ),
                tags=(f.risk,),
            )

        self.page_lbl.configure(text=f"Page {self.page_index + 1}/{total_pages} ({total:,})".replace(",", " "))

    # ── Interactions tableau ─────────────────────────────────

    def _on_tree_click(self, event):
        region = self.tree.identify("region", event.x, event.y)
        if region != "cell":
            return
        col = self.tree.identify_column(event.x)
        iid = self.tree.identify_row(event.y)
        if not iid or col != "#1":
            return
        item = self.iid_to_item.get(iid)
        if item:
            item.selected = not item.selected
            self.tree.set(iid, "sel", "☑" if item.selected else "☐")
            self._update_selection_summary()
            return "break"

    def _on_space_toggle(self, _event=None):
        self._toggle_highlighted_rows()
        return "break"

    def _toggle_highlighted_rows(self):
        sel_iids = self.tree.selection()
        if not sel_iids:
            return
        first_item = self.iid_to_item.get(sel_iids[0])
        target_state = not first_item.selected if first_item else True
        for iid in sel_iids:
            item = self.iid_to_item.get(iid)
            if item:
                item.selected = target_state
                self.tree.set(iid, "sel", "☑" if target_state else "☐")
        self._update_selection_summary()

    def _on_tree_double_click(self, _event=None):
        self._open_focused_in_explorer()

    def _on_right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            if iid not in self.tree.selection():
                self.tree.selection_set(iid)
            self.tree.focus(iid)
            self._on_tree_select()
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _get_focused_item(self) -> Optional[DetectedFile]:
        iid = self.tree.focus()
        if not iid:
            sel = self.tree.selection()
            iid = sel[0] if sel else ""
        return self.iid_to_item.get(iid)

    def _on_tree_select(self, _event=None):
        item = self._get_focused_item()
        if not item:
            self.open_btn.configure(state="disabled")
            self.excl_btn.configure(state="disabled")
            return
        self.open_btn.configure(state="normal")
        self.excl_btn.configure(state="normal")
        self.inspector_lbl.configure(
            text=f"📄 {item.path}   •   {item.size_human}   •   Accédé : {item.accessed_date}   •   {item.reason}"
        )

    def _open_focused_in_explorer(self):
        item = self._get_focused_item()
        if item:
            open_in_explorer(item.path)

    def _copy_focused_path(self):
        item = self._get_focused_item()
        if item:
            self.clipboard_clear()
            self.clipboard_append(item.path)

    def _exclude_focused(self):
        item = self._get_focused_item()
        if not item:
            return
        self.app.config_data.add_exclusion(item.path)
        norm = os.path.normcase(os.path.normpath(item.path))
        self.app.scanner.results = [
            f for f in self.app.scanner.results if os.path.normcase(os.path.normpath(f.path)) != norm
        ]
        self.app.scanner.total_size = sum(f.size for f in self.app.scanner.results)
        self.app.scanner.files_detected = len(self.app.scanner.results)
        self.app.refresh_sidebar_status()
        self._apply_filters()

    def _delete_focused_only(self):
        item = self._get_focused_item()
        if item:
            ConfirmDialog(self, self.app, [item])

    # ── Presets de sélection ─────────────────────────────────

    def _select_safe_only(self):
        for f in self.app.scanner.results:
            f.selected = f.risk == "low"
        self._render_table()
        self._update_selection_summary()

    def _select_filtered(self):
        for f in self.filtered_items:
            f.selected = True
        self._render_table()
        self._update_selection_summary()

    def _deselect_filtered(self):
        for f in self.filtered_items:
            f.selected = False
        self._render_table()
        self._update_selection_summary()

    def _invert_filtered(self):
        for f in self.filtered_items:
            f.selected = not f.selected
        self._render_table()
        self._update_selection_summary()

    def _update_selection_summary(self):
        sel_files = [f for f in self.app.scanner.results if f.selected]
        sel_size = sum(f.size for f in sel_files)
        med_high = sum(1 for f in sel_files if f.risk in ("medium", "high"))
        warn_txt = f"  (⚠️ dont {med_high} modéré/à vérifier)" if med_high else ""
        self.selected_label.configure(
            text=f"☑️ {len(sel_files):,} sélectionnés  •  {human_size(sel_size)}{warn_txt}".replace(",", " ")
        )
        if sel_files:
            self.clean_btn.configure(
                state="normal",
                text=f"🗑️  Supprimer ({len(sel_files):,} • {human_size(sel_size)})".replace(",", " "),
            )
        else:
            self.clean_btn.configure(state="disabled", text="🗑️  Aucun élément sélectionné")

    # ── Export & Nettoyage ───────────────────────────────────

    def _export(self, fmt: str):
        items = self.filtered_items or self.app.scanner.results
        if not items:
            return
        ext = ".csv" if fmt == "csv" else ".json"
        out_path = filedialog.asksaveasfilename(
            title=f"Exporter les résultats en {fmt.upper()}",
            defaultextension=ext,
            initialfile=f"pcmopping_audit{ext}",
            filetypes=[(fmt.upper(), f"*{ext}")],
        )
        if not out_path:
            return
        try:
            if fmt == "csv":
                with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.writer(f, delimiter=";")
                    writer.writerow(["Selectionne", "Nom", "Categorie", "Taille_octets", "Taille", "Modifie", "Accede", "Risque", "Raison", "Chemin"])
                    for it in items:
                        writer.writerow([it.selected, it.filename, it.category_name, it.size, it.size_human, it.modified_date, it.accessed_date, it.risk, it.reason, it.path])
            else:
                payload = [
                    {
                        "selected": it.selected,
                        "name": it.filename,
                        "category": it.category_name,
                        "size": it.size,
                        "modified": it.modified_date,
                        "accessed": it.accessed_date,
                        "risk": it.risk,
                        "reason": it.reason,
                        "path": it.path,
                    }
                    for it in items
                ]
                with open(out_path, "w", encoding="utf-8") as f:
                    json.dump(payload, f, ensure_ascii=False, indent=2)
            messagebox.showinfo("Export réussi", f"{len(items):,} éléments exportés vers :\n{out_path}")
        except OSError as exc:
            messagebox.showerror("Erreur d'export", str(exc))

    def _ask_clean(self):
        files = [f for f in self.app.scanner.results if f.selected]
        if files:
            ConfirmDialog(self, self.app, files)


# ╔══════════════════════════════════════════════════════════════╗
# ║  PAGE PARAMÈTRES & EXCLUSIONS                                ║
# ╚══════════════════════════════════════════════════════════════╝


class SettingsPage(ctk.CTkFrame):

    def __init__(self, parent, app: PCMoppingApp):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.cat_vars: Dict[str, ctk.BooleanVar] = {}
        self._build()

    def _build(self):
        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=28, pady=18)

        ctk.CTkLabel(scroll, text="⚙️ Paramètres & Exclusions", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(6, 16))

        # ── Seuils & options ──
        cfg = self.app.config_data
        thresh_card = ctk.CTkFrame(scroll, fg_color=COLORS["bg_card"], corner_radius=12)
        thresh_card.pack(fill="x", pady=(0, 18))
        ti = ctk.CTkFrame(thresh_card, fg_color="transparent")
        ti.pack(fill="x", padx=18, pady=14)

        ctk.CTkLabel(ti, text="🎛️ Seuils de détection", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(0, 10))

        self.unused_var = ctk.StringVar(value=str(cfg.unused_days))
        self.large_var = ctk.StringVar(value=str(cfg.large_file_mb))
        self.installer_var = ctk.StringVar(value=str(cfg.old_installer_days))
        self.dup_var = ctk.BooleanVar(value=cfg.detect_duplicates)
        self.empty_dir_var = ctk.BooleanVar(value=cfg.detect_empty_dirs)
        self.trash_var = ctk.BooleanVar(value=cfg.use_trash)

        grid = ctk.CTkFrame(ti, fg_color="transparent")
        grid.pack(fill="x", pady=(0, 10))
        for r, (lbl, var) in enumerate(
            [
                ("Fichiers considérés inutilisés après (jours) :", self.unused_var),
                ("Seuil des gros fichiers oubliés (Mo) :", self.large_var),
                ("Anciens installateurs Téléchargements (jours) :", self.installer_var),
            ]
        ):
            ctk.CTkLabel(grid, text=lbl, font=FONTS["body"], text_color=COLORS["text_secondary"]).grid(row=r, column=0, sticky="w", pady=4)
            ctk.CTkEntry(grid, textvariable=var, width=90, fg_color=COLORS["bg_input"], border_color=COLORS["border"]).grid(row=r, column=1, padx=14, pady=4, sticky="w")

        ctk.CTkCheckBox(ti, text="Détecter les doublons exacts par empreinte SHA-256", variable=self.dup_var, font=FONTS["body"], fg_color=COLORS["accent"], command=self._save_settings).pack(anchor="w", pady=3)
        ctk.CTkCheckBox(ti, text="Détecter les dossiers complètement vides", variable=self.empty_dir_var, font=FONTS["body"], fg_color=COLORS["accent"], command=self._save_settings).pack(anchor="w", pady=3)
        ctk.CTkCheckBox(ti, text="Envoyer vers la Corbeille Windows par défaut (réversible)", variable=self.trash_var, font=FONTS["body"], fg_color=COLORS["accent"], command=self._save_settings).pack(anchor="w", pady=3)

        ctk.CTkButton(ti, text="💾 Enregistrer les seuils", width=180, height=34, fg_color=COLORS["accent"], hover_color=COLORS["accent_hover"], command=self._save_settings).pack(anchor="w", pady=(10, 0))

        # ── Catégories actives ──
        hdr_cat = ctk.CTkFrame(scroll, fg_color="transparent")
        hdr_cat.pack(fill="x", pady=(6, 8))
        ctk.CTkLabel(hdr_cat, text="📁 Catégories analysées", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(side="left")
        ctk.CTkButton(hdr_cat, text="Tout activer", width=110, height=28, font=FONTS["tiny"], fg_color=COLORS["bg_card"], command=lambda: self._bulk_cats(True)).pack(side="right", padx=3)
        ctk.CTkButton(hdr_cat, text="Sans risque seul.", width=130, height=28, font=FONTS["tiny"], fg_color=COLORS["bg_card"], command=self._safe_cats_only).pack(side="right", padx=3)

        for cat in CATEGORIES:
            row = ctk.CTkFrame(scroll, fg_color=COLORS["bg_card"], corner_radius=10)
            row.pack(fill="x", pady=2)
            inner = ctk.CTkFrame(row, fg_color="transparent")
            inner.pack(fill="x", padx=14, pady=9)
            v = ctk.BooleanVar(value=cfg.is_category_enabled(cat.id))
            self.cat_vars[cat.id] = v
            ctk.CTkCheckBox(
                inner,
                text=f"{cat.icon}  {cat.name}",
                variable=v,
                font=FONTS["body"],
                fg_color=COLORS["accent"],
                text_color=COLORS["text_primary"],
                command=self._save_settings,
            ).pack(side="left")
            ctk.CTkLabel(inner, text=cat.description, font=FONTS["tiny"], text_color=COLORS["text_muted"]).pack(side="right")

        # ── Exclusions / Liste blanche ──
        excl_hdr = ctk.CTkFrame(scroll, fg_color="transparent")
        excl_hdr.pack(fill="x", pady=(22, 8))
        ctk.CTkLabel(excl_hdr, text="🛡️ Liste blanche (chemins exclus)", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(side="left")
        ctk.CTkButton(excl_hdr, text="➕ Dossier", width=100, height=30, font=FONTS["tiny"], fg_color=COLORS["accent"], command=self._add_excl_dir).pack(side="right", padx=3)
        ctk.CTkButton(excl_hdr, text="➕ Fichier", width=100, height=30, font=FONTS["tiny"], fg_color=COLORS["bg_card"], command=self._add_excl_file).pack(side="right", padx=3)

        self.excl_container = ctk.CTkFrame(scroll, fg_color="transparent")
        self.excl_container.pack(fill="x")
        self._render_exclusions()

        # ── Dépendances & Environnement ──
        ctk.CTkLabel(scroll, text="🔧 Environnement & Bibliothèques", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(22, 8))
        deps = [
            ("customtkinter", True, "Interface graphique moderne"),
            ("psutil", HAS_PSUTIL, "Métriques disques et partitions"),
            ("send2trash", HAS_SEND2TRASH, "Suppression sécurisée vers la Corbeille"),
            ("Droits Administrateur", is_admin(), "Requis pour Windows Update / Prefetch / C:\\Windows\\Temp"),
        ]
        for name, ok, desc in deps:
            row = ctk.CTkFrame(scroll, fg_color=COLORS["bg_card"], corner_radius=10)
            row.pack(fill="x", pady=2)
            inner = ctk.CTkFrame(row, fg_color="transparent")
            inner.pack(fill="x", padx=14, pady=8)
            ctk.CTkLabel(inner, text=name, font=FONTS["body_bold"], text_color=COLORS["text_primary"]).pack(side="left")
            ctk.CTkLabel(inner, text="✅ Actif" if ok else "⚠️ Non actif", font=FONTS["small_bold"], text_color=COLORS["success"] if ok else COLORS["warning"]).pack(side="right", padx=(10, 0))
            ctk.CTkLabel(inner, text=desc, font=FONTS["tiny"], text_color=COLORS["text_muted"]).pack(side="right")

    def _save_settings(self):
        cfg = self.app.config_data
        try:
            cfg.unused_days = max(7, int(self.unused_var.get()))
        except ValueError:
            pass
        try:
            cfg.large_file_mb = max(10, int(self.large_var.get()))
        except ValueError:
            pass
        try:
            cfg.old_installer_days = max(1, int(self.installer_var.get()))
        except ValueError:
            pass
        cfg.detect_duplicates = self.dup_var.get()
        cfg.detect_empty_dirs = self.empty_dir_var.get()
        cfg.use_trash = self.trash_var.get()
        for cid, var in self.cat_vars.items():
            cfg.enabled_categories[cid] = var.get()
        cfg.save()

    def _bulk_cats(self, state: bool):
        for var in self.cat_vars.values():
            var.set(state)
        self._save_settings()

    def _safe_cats_only(self):
        for cid, var in self.cat_vars.items():
            var.set(CATEGORY_MAP[cid].risk == "low")
        self._save_settings()

    def _render_exclusions(self):
        for w in self.excl_container.winfo_children():
            w.destroy()
        paths = self.app.config_data.excluded_paths
        if not paths:
            ctk.CTkLabel(self.excl_container, text="Aucune exclusion personnalisée pour le moment.", font=FONTS["small"], text_color=COLORS["text_muted"]).pack(anchor="w", pady=4)
            return
        for p in paths:
            row = ctk.CTkFrame(self.excl_container, fg_color=COLORS["bg_card"], corner_radius=8)
            row.pack(fill="x", pady=2)
            inner = ctk.CTkFrame(row, fg_color="transparent")
            inner.pack(fill="x", padx=12, pady=6)
            ctk.CTkLabel(inner, text=p, font=FONTS["small"], text_color=COLORS["text_secondary"], anchor="w").pack(side="left", fill="x", expand=True)
            ctk.CTkButton(inner, text="✖ Retirer", width=80, height=26, font=FONTS["tiny"], fg_color=COLORS["bg_input"], hover_color=COLORS["danger"], command=lambda path=p: self._remove_excl(path)).pack(side="right")

    def _add_excl_dir(self):
        d = filedialog.askdirectory(title="Exclure un dossier de toutes les analyses")
        if d:
            self.app.config_data.add_exclusion(d)
            self._render_exclusions()

    def _add_excl_file(self):
        f = filedialog.askopenfilename(title="Exclure un fichier de toutes les analyses")
        if f:
            self.app.config_data.add_exclusion(f)
            self._render_exclusions()

    def _remove_excl(self, path: str):
        self.app.config_data.remove_exclusion(path)
        self._render_exclusions()


# ╔══════════════════════════════════════════════════════════════╗
# ║  PAGE HISTORIQUE                                             ║
# ╚══════════════════════════════════════════════════════════════╝


class HistoryPage(ctk.CTkFrame):

    def __init__(self, parent, app: PCMoppingApp):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._build()

    def _build(self):
        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=28, pady=18)

        hdr = ctk.CTkFrame(scroll, fg_color="transparent")
        hdr.pack(fill="x", pady=(6, 16))
        ctk.CTkLabel(hdr, text="📜 Historique des nettoyages", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(side="left")

        history = self.app.config_data.history
        if history:
            ctk.CTkButton(hdr, text="🗑️ Vider l'historique", width=150, height=32, font=FONTS["tiny"], fg_color=COLORS["bg_card"], hover_color=COLORS["danger"], command=self._clear_history).pack(side="right")

        total_freed = sum(h.get("freed_bytes", 0) for h in history)
        total_files = sum(h.get("deleted_count", 0) for h in history)
        ctk.CTkLabel(
            scroll,
            text=f"Total cumulé : {total_files:,} éléments supprimés  •  {human_size(total_freed)} libérés".replace(",", " "),
            font=FONTS["body"],
            text_color=COLORS["success"],
        ).pack(anchor="w", pady=(0, 14))

        if not history:
            ctk.CTkLabel(scroll, text="Aucun nettoyage effectué pour l'instant.", font=FONTS["body"], text_color=COLORS["text_muted"]).pack(anchor="w", pady=20)
            return

        for entry in history:
            row = ctk.CTkFrame(scroll, fg_color=COLORS["bg_card"], corner_radius=10)
            row.pack(fill="x", pady=4)
            inner = ctk.CTkFrame(row, fg_color="transparent")
            inner.pack(fill="x", padx=16, pady=10)
            trash_txt = "♻️ Corbeille" if entry.get("used_trash") else "🔥 Définitif"
            ctk.CTkLabel(
                inner,
                text=f"🕐 {entry.get('timestamp', '—')}   •   Mode : {entry.get('scan_mode', '—')}   •   {trash_txt}",
                font=FONTS["body_bold"],
                text_color=COLORS["text_primary"],
            ).pack(side="left")
            err = entry.get("error_count", 0)
            err_txt = f"  ({err} err.)" if err else ""
            ctk.CTkLabel(
                inner,
                text=f"{entry.get('deleted_count', 0):,} élém.  •  {human_size(entry.get('freed_bytes', 0))}{err_txt}".replace(",", " "),
                font=FONTS["body_bold"],
                text_color=COLORS["accent"],
            ).pack(side="right")

    def _clear_history(self):
        self.app.config_data.history = []
        self.app.config_data.save()
        self.app.show_page("history")


# ╔══════════════════════════════════════════════════════════════╗
# ║  DIALOGUES DE CONFIRMATION & PROGRESSION                     ║
# ╚══════════════════════════════════════════════════════════════╝


class ConfirmDialog(ctk.CTkToplevel):
    """Dialogue de confirmation détaillé avant suppression."""

    def __init__(self, parent, app: PCMoppingApp, files: List[DetectedFile]):
        super().__init__(parent)
        self.title("Confirmer le nettoyage")
        self.geometry("520x350")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["bg_dark"])
        self.app = app
        self.parent_page = parent
        self.files = files

        self.grab_set()
        self.transient(parent)
        self.focus_force()

        self.update_idletasks()
        x = parent.winfo_rootx() + parent.winfo_width() // 2 - 260
        y = parent.winfo_rooty() + parent.winfo_height() // 2 - 175
        self.geometry(f"+{max(0, x)}+{max(0, y)}")

        c = ctk.CTkFrame(self, fg_color="transparent")
        c.pack(fill="both", expand=True, padx=24, pady=18)

        total_size = sum(f.size for f in files)
        low_cnt = sum(1 for f in files if f.risk == "low")
        med_cnt = sum(1 for f in files if f.risk == "medium")
        high_cnt = sum(1 for f in files if f.risk == "high")

        ctk.CTkLabel(c, text="⚠️", font=FONTS["icon_large"]).pack(pady=(0, 8))
        ctk.CTkLabel(
            c,
            text=f"Supprimer {len(files):,} élément(s) ?\nEspace libéré : {human_size(total_size)}".replace(",", " "),
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
            justify="center",
        ).pack(pady=(0, 8))

        ctk.CTkLabel(
            c,
            text=f"✅ {low_cnt} sans risque   •   ⚠️ {med_cnt} modéré(s)   •   🔴 {high_cnt} à vérifier",
            font=FONTS["small"],
            text_color=COLORS["warning"] if (med_cnt or high_cnt) else COLORS["success"],
        ).pack(pady=(0, 14))

        self.trash_var = ctk.BooleanVar(value=HAS_SEND2TRASH and app.config_data.use_trash)
        trash_cb = ctk.CTkCheckBox(
            c,
            text="Envoyer vers la Corbeille Windows (recommandé, réversible)",
            variable=self.trash_var,
            font=FONTS["small"],
            fg_color=COLORS["accent"],
        )
        trash_cb.pack(pady=(0, 14))
        if not HAS_SEND2TRASH:
            trash_cb.configure(state="disabled")
            ctk.CTkLabel(c, text="⚠ send2trash absent — suppression définitive uniquement", font=FONTS["tiny"], text_color=COLORS["warning"]).pack(pady=(0, 8))

        bf = ctk.CTkFrame(c, fg_color="transparent")
        bf.pack(fill="x", pady=(8, 0))
        ctk.CTkButton(bf, text="Annuler", font=FONTS["body_bold"], fg_color=COLORS["bg_card"], hover_color=COLORS["bg_card_hover"], width=180, height=42, command=self.destroy).pack(side="left", expand=True, padx=6)
        ctk.CTkButton(bf, text="🗑️ Supprimer", font=FONTS["body_bold"], fg_color=COLORS["danger"], hover_color=COLORS["danger_hover"], width=180, height=42, command=self._confirm).pack(side="right", expand=True, padx=6)

    def _confirm(self):
        use_trash = self.trash_var.get() and HAS_SEND2TRASH
        self.destroy()
        CleaningProgress(self.parent_page, self.app, self.files, use_trash)


class CleaningProgress(ctk.CTkToplevel):
    """Fenêtre de progression du nettoyage avec rapport d'erreurs détaillé."""

    def __init__(self, parent, app: PCMoppingApp, files: List[DetectedFile], use_trash: bool):
        super().__init__(parent)
        self.title("Nettoyage en cours…")
        self.geometry("560x390")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["bg_dark"])
        self.app = app
        self.files = files
        self.use_trash = use_trash

        self._deleted = 0
        self._freed = 0
        self._errors: List[str] = []
        self._current = 0
        self._total = len(files)
        self._done = False
        self._deleted_paths: set = set()

        self.grab_set()
        self.transient(parent)
        self.focus_force()

        self.update_idletasks()
        x = parent.winfo_rootx() + parent.winfo_width() // 2 - 280
        y = parent.winfo_rooty() + parent.winfo_height() // 2 - 195
        self.geometry(f"+{max(0, x)}+{max(0, y)}")

        c = ctk.CTkFrame(self, fg_color="transparent")
        c.pack(fill="both", expand=True, padx=24, pady=18)

        self.status_lbl = ctk.CTkLabel(c, text="🗑️ Suppression en cours…", font=FONTS["subheading"], text_color=COLORS["text_primary"])
        self.status_lbl.pack(pady=(6, 12))

        self.pb = ctk.CTkProgressBar(c, width=480, height=10, progress_color=COLORS["danger"], fg_color=COLORS["bg_card"])
        self.pb.pack(pady=(0, 8))
        self.pb.set(0)

        self.detail_lbl = ctk.CTkLabel(c, text="", font=FONTS["small"], text_color=COLORS["text_secondary"])
        self.detail_lbl.pack(pady=(0, 4))

        self.stats_lbl = ctk.CTkLabel(c, text="", font=FONTS["body"], text_color=COLORS["text_muted"])
        self.stats_lbl.pack(pady=(0, 10))

        self.err_box = ctk.CTkTextbox(c, height=110, fg_color=COLORS["bg_card"], text_color=COLORS["warning_light"], font=FONTS["tiny"])
        self.err_box.pack(fill="x", pady=(0, 12))
        self.err_box.insert("1.0", "Journal de suppression prêt…\n")
        self.err_box.configure(state="disabled")

        self.close_btn = ctk.CTkButton(
            c,
            text="Fermer",
            font=FONTS["body_bold"],
            fg_color=COLORS["bg_card"],
            hover_color=COLORS["accent"],
            height=40,
            width=180,
            state="disabled",
            command=self._close,
        )
        self.close_btn.pack()

        threading.Thread(target=self._clean, daemon=True).start()
        self._poll()

    def _clean(self):
        # Trier les dossiers vides les plus profonds en premier
        ordered = sorted(self.files, key=lambda it: (not it.is_dir, -it.path.count("\\")))
        for idx, f in enumerate(ordered):
            self._current = idx + 1
            try:
                if not os.path.exists(f.path):
                    self._deleted_paths.add(f.path)
                    continue
                if self.use_trash:
                    _s2t(os.path.normpath(f.path))
                else:
                    if f.is_dir:
                        os.rmdir(f.path)
                    else:
                        os.remove(f.path)
                self._deleted += 1
                self._freed += f.size
                self._deleted_paths.add(f.path)
            except Exception as e:
                self._errors.append(f"{f.filename} : {e}")
        self._done = True

    def _poll(self):
        if not self.winfo_exists():
            return
        p = self._current / max(self._total, 1)
        self.pb.set(p)
        self.detail_lbl.configure(text=f"Élément {self._current} / {self._total}")
        self.stats_lbl.configure(
            text=f"{self._deleted:,} supprimés  •  {human_size(self._freed)} libérés  •  {len(self._errors)} erreurs".replace(",", " ")
        )
        if self._done:
            self._on_done()
        else:
            self.after(80, self._poll)

    def _on_done(self):
        self.status_lbl.configure(text="✅ Nettoyage terminé !")
        self.pb.set(1.0)
        self.pb.configure(progress_color=COLORS["success"])
        self.close_btn.configure(state="normal")

        msg = f"{self._deleted:,} supprimés  •  {human_size(self._freed)} libérés".replace(",", " ")
        if self._errors:
            msg += f"  •  ⚠ {len(self._errors)} ignorés (verrouillés/protégés)"
        self.stats_lbl.configure(text=msg, text_color=COLORS["warning"] if self._errors else COLORS["success"])

        self.err_box.configure(state="normal")
        self.err_box.delete("1.0", "end")
        if self._errors:
            self.err_box.insert("1.0", "\n".join(self._errors[:200]))
        else:
            self.err_box.insert("1.0", f"Aucun incident. {self._deleted} élément(s) nettoyé(s) avec succès.")
        self.err_box.configure(state="disabled")

        self.app.config_data.add_history_entry(
            scan_mode=self.app.scanner.scan_mode,
            deleted_count=self._deleted,
            freed_bytes=self._freed,
            error_count=len(self._errors),
            used_trash=self.use_trash,
        )

    def _close(self):
        self.app.scanner.results = [f for f in self.app.scanner.results if f.path not in self._deleted_paths]
        self.app.scanner.total_size = sum(f.size for f in self.app.scanner.results)
        self.app.scanner.files_detected = len(self.app.scanner.results)
        self.destroy()
        self.app.show_page("results")
