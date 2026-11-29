"""
PCMopping - Pages Pro minimalistes (Noir / Blanc / Gris) :
Analyseur Disque, Nettoyeur de Registre, Outils Système (Démarrage, Programmes,
Extensions Navigateurs, Tâches Planifiées, Broyeur & Espace Libre, Processus & DNS),
Paramètres & Historique.
"""

import importlib.util
import os
import queue
import threading
import tkinter as tk
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional

import customtkinter as ctk

from pcmopping.core.audit import (
    AuditLogError,
    AuditRecordAfterOperationError,
    append_audit_event,
    audit_directory,
    audited_operation,
    read_recent_audit_events,
)
from pcmopping.core.config import get_backup_dir
from pcmopping.core.disk_analyzer import TYPE_GROUPS, DiskAnalyzer, FolderNode
from pcmopping.core.enterprise_policy import PolicyConfigurationError
from pcmopping.core.quarantine import (
    QuarantineError,
    list_quarantined_items,
    purge_quarantined_item,
    restore_quarantined_item,
)
from pcmopping.core.registry_cleaner import RegistryCleaner, RegistryIssue
from pcmopping.core.scanner import CATEGORIES, CATEGORY_MAP, get_local_drives, human_size
from pcmopping.core.system_tools import (
    BrowserExtension,
    InstalledProgram,
    ProcessInfo,
    ScheduledTaskInfo,
    StartupItem,
    create_scheduled_task,
    delete_scheduled_task,
    delete_startup_item,
    flush_dns_cache,
    get_browser_extensions,
    get_installed_programs,
    get_running_processes,
    get_scheduled_task_status,
    get_scheduled_tasks_list,
    get_startup_items,
    is_admin,
    open_in_explorer,
    relaunch_as_admin,
    remove_program_registry_entry,
    run_uninstaller,
    set_scheduled_task_enabled,
    shred_path,
    terminate_process,
    toggle_startup_item,
    wipe_free_space,
)
from pcmopping.ui.theme import (
    COLORS,
    FONTS,
    attach_tree_scrollbars,
    bind_entry_with_var,
    card_kwargs,
    checkbox_kwargs,
    get_theme_mode,
    optionmenu_kwargs,
    primary_btn_kwargs,
    secondary_btn_kwargs,
    truncate_middle,
)

try:
    import psutil

    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

HAS_SEND2TRASH = importlib.util.find_spec("send2trash") is not None


def _audit_display_path(value: object) -> str:
    return str(value or "—").replace("\r", " ").replace("\n", " ")


def _run_async(app: Any, work: Callable[[], Any], on_done: Callable[[Any], None]) -> None:
    """Délègue un travail bloquant au pool d'arrière-plan de l'application (repli synchrone)."""
    runner = getattr(app, "run_in_background", None)
    if callable(runner):
        runner(work, on_done)
        return
    try:
        result = work()
    except Exception as exc:
        result = exc
    on_done(result)


_PAGE_CHUNK = 50


def _collect_process_snapshot() -> tuple:
    cpu = None
    vm = None
    if HAS_PSUTIL:
        try:
            cpu = psutil.cpu_percent(interval=0.05)
            vm = psutil.virtual_memory()
        except Exception:
            pass
    try:
        procs = get_running_processes(150)
    except Exception:
        procs = []
    return cpu, vm, procs


def _tools_job_runner(results: "queue.SimpleQueue", job_id: int, work: Callable[[], Any], default: Any) -> None:
    try:
        result = work()
    except Exception:
        result = default
    work = None
    results.put((job_id, result))


def _px(app: Any, logical_px: int) -> int:
    fn = getattr(app, "px", None)
    return fn(logical_px) if callable(fn) else logical_px


def _clean_group_label(raw: str) -> str:
    """Supprime un éventuel préfixe emoji d'un libellé TYPE_GROUPS pour rester purement monochrome."""
    parts = (raw or "").split(" ", 1)
    if len(parts) == 2 and not parts[0][0].isalnum():
        return parts[1].strip()
    return raw


def _tabview_kwargs() -> Dict[str, object]:
    return {
        "fg_color": COLORS["bg_card"],
        "border_width": 1,
        "border_color": COLORS["border"],
        "segmented_button_fg_color": COLORS["bg_sidebar"],
        "segmented_button_selected_color": COLORS["bg_card_hover"],
        "segmented_button_selected_hover_color": COLORS["border_strong"],
        "segmented_button_unselected_color": COLORS["bg_sidebar"],
        "segmented_button_unselected_hover_color": COLORS["bg_card"],
        "text_color": COLORS["text_primary"],
    }


# ╔══════════════════════════════════════════════════════════════╗
# ║  1. ANALYSEUR D'ESPACE DISQUE VISUEL                         ║
# ╚══════════════════════════════════════════════════════════════╝


class DiskAnalyzerPage(ctk.CTkFrame):
    """Analyse l'occupation disque par dossier et par type de fichier."""

    def __init__(self, parent, app: Any):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.analyzer = DiskAnalyzer()
        drives = get_local_drives()
        default_drive = drives[0] if drives else "C:\\"
        self.drive_var = ctk.StringVar(value=default_drive)
        self.target_var = ctk.StringVar(value=default_drive)
        self._node_map: Dict[str, FolderNode] = {}
        self._top_map: Dict[str, str] = {}
        self._build(drives)

    def _build(self, drives: List[str]):
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=24, pady=(16, 8))

        ctk.CTkLabel(top, text="Analyseur d'espace disque", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w")
        ctk.CTkLabel(
            top,
            text="Visualisez ce qui occupe votre disque par type de fichiers, par dossiers et identifiez les plus gros fichiers.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 10))

        ctrl = ctk.CTkFrame(self, **card_kwargs(10))
        ctrl.pack(fill="x", padx=24, pady=(0, 10))
        ci = ctk.CTkFrame(ctrl, fg_color="transparent")
        ci.pack(fill="x", padx=14, pady=12)

        self.scan_btn = ctk.CTkButton(
            ci,
            text="Analyser l'espace",
            width=165,
            height=34,
            font=FONTS["small_bold"],
            corner_radius=7,
            **primary_btn_kwargs(),
            command=self._toggle_scan,
        )
        self.scan_btn.pack(side="right")

        ctk.CTkButton(ci, text="Dossier…", width=96, height=34, corner_radius=7, **secondary_btn_kwargs(), command=self._browse).pack(side="right", padx=(0, 8))

        if drives:
            ctk.CTkOptionMenu(
                ci,
                variable=self.drive_var,
                values=drives,
                width=92,
                height=34,
                **optionmenu_kwargs(),
                command=lambda v: self.target_var.set(v),
            ).pack(side="left", padx=(0, 8))

        self.target_entry = ctk.CTkEntry(
            ci,
            placeholder_text="Sélectionnez un lecteur ou un dossier à analyser…",
            placeholder_text_color=COLORS["text_secondary"],
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            height=34,
        )
        self.target_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        bind_entry_with_var(self.target_entry, self.target_var)

        self.status_lbl = ctk.CTkLabel(self, text="Sélectionnez un lecteur ou dossier puis cliquez sur Analyser l'espace.", font=FONTS["small"], text_color=COLORS["text_muted"])
        self.status_lbl.pack(anchor="w", padx=26, pady=(0, 6))

        self.breakdown_card = ctk.CTkFrame(self, **card_kwargs(10))
        self.breakdown_card.pack(fill="x", padx=24, pady=(0, 10))
        self.breakdown_inner = ctk.CTkFrame(self.breakdown_card, fg_color="transparent")
        self.breakdown_inner.pack(fill="x", padx=14, pady=10)
        ctk.CTkLabel(self.breakdown_inner, text="Répartition par type de fichiers (en attente d'analyse)", font=FONTS["small"], text_color=COLORS["text_muted"]).pack(anchor="w")

        self.tabs = ctk.CTkTabview(self, **_tabview_kwargs())
        self.tabs.pack(fill="both", expand=True, padx=24, pady=(0, 14))
        t_dirs = self.tabs.add("Arborescence des dossiers")
        t_top = self.tabs.add("Top 200 plus gros fichiers")

        self.dir_tree = ttk.Treeview(t_dirs, columns=("size", "pct", "files", "path"), show="tree headings", style="PCMopping.Treeview")
        self.dir_tree.heading("#0", text="Dossier")
        self.dir_tree.heading("size", text="Taille totale")
        self.dir_tree.heading("pct", text="%")
        self.dir_tree.heading("files", text="Fichiers")
        self.dir_tree.heading("path", text="Chemin")
        self.dir_tree.column("#0", width=_px(self.app, 280), minwidth=_px(self.app, 140), anchor="w")
        self.dir_tree.column("size", width=_px(self.app, 120), minwidth=_px(self.app, 80), anchor="e")
        self.dir_tree.column("pct", width=_px(self.app, 75), minwidth=_px(self.app, 55), anchor="center")
        self.dir_tree.column("files", width=_px(self.app, 95), minwidth=_px(self.app, 65), anchor="e")
        self.dir_tree.column("path", width=_px(self.app, 400), minwidth=_px(self.app, 160), anchor="w", stretch=True)

        attach_tree_scrollbars(t_dirs, self.dir_tree, padx=(4, 2), pady=(4, 2))
        self.dir_tree.bind("<<TreeviewOpen>>", self._on_expand_dir)
        self.dir_tree.bind("<Double-1>", self._open_selected_dir)
        self.dir_tree.bind("<Button-3>", lambda e: self._popup_path_menu(e, self.dir_tree, self._get_dir_path))

        self.top_tree = ttk.Treeview(t_top, columns=("name", "size", "kind", "modified", "path"), show="headings", style="PCMopping.Treeview")
        for cid, lbl, w, anc in [
            ("name", "Nom du fichier", 230, "w"),
            ("size", "Taille", 110, "e"),
            ("kind", "Type", 205, "w"),
            ("modified", "Modifié", 155, "center"),
            ("path", "Chemin complet", 440, "w"),
        ]:
            self.top_tree.heading(cid, text=lbl)
            self.top_tree.column(cid, width=_px(self.app, w), minwidth=_px(self.app, 60), anchor=anc, stretch=(cid == "path"))

        attach_tree_scrollbars(t_top, self.top_tree, padx=(4, 2), pady=(4, 2))
        self.top_tree.bind("<Double-1>", self._open_selected_top_file)
        self.top_tree.bind("<Button-3>", lambda e: self._popup_path_menu(e, self.top_tree, self._get_top_path))

        self._ctx_path = ""
        self.ctx_menu = tk.Menu(self, tearoff=0, bg=COLORS["bg_sidebar"], fg=COLORS["text_primary"], activebackground=COLORS["bg_card_hover"], activeforeground=COLORS["text_primary"])
        self.ctx_menu.add_command(label="Ouvrir dans l'Explorateur", command=lambda: open_in_explorer(self._ctx_path) if self._ctx_path else None)
        self.ctx_menu.add_command(label="Copier le chemin", command=self._copy_ctx_path)

    def _browse(self):
        d = filedialog.askdirectory(title="Choisir un dossier ou disque")
        if d:
            self.target_var.set(d)

    def _get_dir_path(self, iid: str) -> str:
        node = self._node_map.get(iid)
        return node.path if node else ""

    def _get_top_path(self, iid: str) -> str:
        return self._top_map.get(iid, "")

    def _popup_path_menu(self, event, tree: ttk.Treeview, getter: Callable[[str], str]):
        iid = tree.identify_row(event.y)
        if iid:
            tree.selection_set(iid)
            tree.focus(iid)
            path = getter(iid)
            if path:
                self._ctx_path = path
                self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _copy_ctx_path(self):
        if self._ctx_path:
            self.clipboard_clear()
            self.clipboard_append(self._ctx_path)

    def _toggle_scan(self):
        if self.analyzer.is_running:
            self.analyzer.cancel()
            return
        target = self.target_var.get().strip()
        if not target or not os.path.exists(target):
            messagebox.showwarning("Chemin invalide", "Veuillez sélectionner un dossier ou lecteur existant.")
            return
        self.dir_tree.delete(*self.dir_tree.get_children())
        self.top_tree.delete(*self.top_tree.get_children())
        self._node_map.clear()
        self._top_map.clear()
        self.scan_btn.configure(text="Annuler", **secondary_btn_kwargs())
        self.analyzer.start(target)
        self._poll()

    def _poll(self):
        if not self.winfo_exists():
            return
        cur = truncate_middle(self.analyzer.current_path, 70)
        self.status_lbl.configure(
            text=f"Analyse : {self.analyzer.total_files:,} fichiers • {human_size(self.analyzer.total_size)} • {cur}".replace(",", " ")
        )
        if self.analyzer.is_running:
            self.after(120, self._poll)
        else:
            self.scan_btn.configure(text="Analyser l'espace", border_width=0, **primary_btn_kwargs())
            self._render_results()

    def _render_results(self):
        total = max(1, self.analyzer.total_size)
        self.status_lbl.configure(
            text=f"Terminé en {self.analyzer.duration_sec} s — {self.analyzer.total_files:,} fichiers analysés ({human_size(self.analyzer.total_size)})".replace(",", " ")
        )

        for w in self.breakdown_inner.winfo_children():
            w.destroy()

        entries = []
        for k, sz in self.analyzer.type_sizes.items():
            if k in TYPE_GROUPS:
                lbl = _clean_group_label(TYPE_GROUPS[k][0])
            else:
                lbl = "Autres fichiers"
            entries.append((lbl, sz, self.analyzer.type_counts.get(k, 0)))
        entries.sort(key=lambda x: x[1], reverse=True)

        grid = ctk.CTkFrame(self.breakdown_inner, fg_color="transparent")
        grid.pack(fill="x")
        grid.columnconfigure((0, 1, 2, 3), weight=1, uniform="typecol")

        shades = [COLORS["primary"], COLORS["accent_light"], COLORS["text_secondary"], COLORS["text_muted"]]
        for idx, (lbl, sz, cnt) in enumerate(entries[:8]):
            r, c = divmod(idx, 4)
            pct = (sz / total) * 100.0
            cell = ctk.CTkFrame(grid, fg_color=COLORS["bg_dark"], corner_radius=8, border_width=1, border_color=COLORS["border"])
            cell.grid(row=r, column=c, padx=4, pady=4, sticky="nsew")
            ci = ctk.CTkFrame(cell, fg_color="transparent")
            ci.pack(fill="x", padx=10, pady=6)
            ctk.CTkLabel(ci, text=lbl, font=FONTS["tiny"], text_color=COLORS["text_primary"], anchor="w").pack(anchor="w")
            bar = ctk.CTkProgressBar(ci, progress_color=shades[idx % len(shades)], fg_color=COLORS["border"], height=5, corner_radius=2)
            bar.pack(fill="x", pady=4)
            bar.set(min(1.0, pct / 100.0))
            ctk.CTkLabel(ci, text=f"{human_size(sz)} ({pct:.1f} %) • {cnt:,}".replace(",", " "), font=FONTS["tiny"], text_color=COLORS["text_muted"]).pack(anchor="w")

        if self.analyzer.root_node:
            root_id = self._insert_dir_node("", self.analyzer.root_node, total)
            self.dir_tree.item(root_id, open=True)
            self._populate_children(root_id, self.analyzer.root_node, total)

        for idx, lf in enumerate(self.analyzer.top_files):
            iid = f"top_{idx}"
            self._top_map[iid] = lf.path
            kind_lbl = _clean_group_label(TYPE_GROUPS[lf.kind_key][0]) if lf.kind_key in TYPE_GROUPS else "Autre"
            dt = datetime.fromtimestamp(lf.modified).strftime("%d/%m/%Y %H:%M") if lf.modified else "—"
            self.top_tree.insert(
                "",
                "end",
                iid=iid,
                values=(os.path.basename(lf.path), human_size(lf.size), kind_lbl, dt, lf.path),
            )

    def _insert_dir_node(self, parent_iid: str, node: FolderNode, total_root: int) -> str:
        pct = (node.total_size / max(1, total_root)) * 100.0
        iid = f"dir_{len(self._node_map)}"
        self._node_map[iid] = node
        self.dir_tree.insert(
            parent_iid,
            "end",
            iid=iid,
            text=node.name,
            values=(human_size(node.total_size), f"{pct:.1f} %", f"{node.file_count:,}".replace(",", " "), node.path),
        )
        if node.children:
            self.dir_tree.insert(iid, "end", iid=f"dummy_{iid}", text="Chargement…")
        return iid

    def _populate_children(self, parent_iid: str, node: FolderNode, total_root: int):
        dummy = f"dummy_{parent_iid}"
        if self.dir_tree.exists(dummy):
            self.dir_tree.delete(dummy)
            for child in node.children[:150]:
                self._insert_dir_node(parent_iid, child, total_root)

    def _on_expand_dir(self, _event=None):
        iid = self.dir_tree.focus()
        node = self._node_map.get(iid)
        if node and self.analyzer.root_node:
            self._populate_children(iid, node, max(1, self.analyzer.root_node.total_size))

    def _open_selected_dir(self, _event=None):
        node = self._node_map.get(self.dir_tree.focus())
        if node:
            open_in_explorer(node.path)

    def _open_selected_top_file(self, _event=None):
        p = self._top_map.get(self.top_tree.focus())
        if p:
            open_in_explorer(p)


# ╔══════════════════════════════════════════════════════════════╗
# ║  2. NETTOYEUR DE REGISTRE WINDOWS                            ║
# ╚══════════════════════════════════════════════════════════════╝


class RegistryPage(ctk.CTkFrame):
    """Scanner & Nettoyeur de Registre Windows avec sauvegarde .reg automatique."""

    def __init__(self, parent, app: Any):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.reg_scanner = RegistryCleaner()
        self.iid_to_issue: Dict[str, RegistryIssue] = {}
        self.include_mru_var = ctk.BooleanVar(value=False)
        self._last_issue: Optional[RegistryIssue] = None
        self._build()

    def _build(self):
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=24, pady=(16, 8))

        ctk.CTkLabel(top, text="Nettoyeur de Registre Windows", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w")
        ctk.CTkLabel(
            top,
            text="Détecte les clés orphelines (App Paths, MuiCache, Désinstallations, Démarrage mort, SharedDLLs) avec sauvegarde .reg automatique.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 10))

        bar = ctk.CTkFrame(self, **card_kwargs(10))
        bar.pack(fill="x", padx=24, pady=(0, 10))
        bi = ctk.CTkFrame(bar, fg_color="transparent")
        bi.pack(fill="x", padx=14, pady=10)

        ctk.CTkButton(
            bi,
            text="Sauvegardes .reg",
            width=145,
            height=34,
            font=FONTS["small"],
            corner_radius=7,
            **secondary_btn_kwargs(),
            command=lambda: open_in_explorer(get_backup_dir()),
        ).pack(side="right")

        self.scan_btn = ctk.CTkButton(
            bi,
            text="Analyser le Registre",
            width=185,
            height=34,
            font=FONTS["small_bold"],
            corner_radius=7,
            **primary_btn_kwargs(),
            command=self._start_scan,
        )
        self.scan_btn.pack(side="left", padx=(0, 14))

        ctk.CTkCheckBox(bi, text="Inclure historiques MRU (Win+R / Explorateur)", variable=self.include_mru_var, font=FONTS["small"], **checkbox_kwargs()).pack(side="left", padx=6)

        self.status_lbl = ctk.CTkLabel(self, text="Prêt. Aucune modification n'est appliquée sans confirmation ni sauvegarde .reg.", font=FONTS["small"], text_color=COLORS["text_muted"])
        self.status_lbl.pack(anchor="w", padx=26, pady=(0, 6))

        # Empiler barre d'action et inspecteur AVANT wrap pour garantir leur affichage à 700px
        bottom = ctk.CTkFrame(self, fg_color=COLORS["bg_sidebar"], height=64, corner_radius=0)
        bottom.pack(fill="x", side="bottom")
        bottom.pack_propagate(False)
        ctk.CTkFrame(bottom, height=1, fg_color=COLORS["border"]).pack(fill="x", side="top")
        bb = ctk.CTkFrame(bottom, fg_color="transparent")
        bb.pack(fill="both", expand=True, padx=24)

        self.clean_btn = ctk.CTkButton(
            bb,
            text="Corriger la sélection",
            width=260,
            height=40,
            font=FONTS["body_bold"],
            corner_radius=8,
            state="disabled",
            **primary_btn_kwargs(),
            command=self._clean_selected,
        )
        self.clean_btn.pack(side="right", pady=12)

        ctk.CTkButton(bb, text="Faible risque", width=112, height=32, font=FONTS["tiny"], **secondary_btn_kwargs(), command=self._select_low_only).pack(side="left", pady=16, padx=(0, 6))
        ctk.CTkButton(bb, text="Tout cocher", width=106, height=32, font=FONTS["tiny"], **secondary_btn_kwargs(), command=lambda: self._bulk(True)).pack(side="left", pady=16, padx=(0, 6))
        ctk.CTkButton(bb, text="Tout décocher", width=116, height=32, font=FONTS["tiny"], **secondary_btn_kwargs(), command=lambda: self._bulk(False)).pack(side="left", pady=16)

        self.inspector = ctk.CTkFrame(self, height=46, **card_kwargs(10))
        self.inspector.pack(fill="x", side="bottom", padx=24, pady=(0, 8))
        self.inspector.pack_propagate(False)
        insp = ctk.CTkFrame(self.inspector, fg_color="transparent")
        insp.pack(fill="both", expand=True, padx=14, pady=6)
        self.copy_key_btn = ctk.CTkButton(insp, text="Copier clé", width=102, height=28, font=FONTS["tiny"], state="disabled", **secondary_btn_kwargs(), command=self._copy_focused_key)
        self.copy_key_btn.pack(side="right", padx=(8, 0))
        self.inspector_lbl = ctk.CTkLabel(insp, text="Cliquez sur ☑ pour cocher/décocher. Sélectionnez une ligne pour afficher la clé complète.", font=FONTS["small"], text_color=COLORS["text_secondary"], anchor="w")
        self.inspector_lbl.pack(side="left", fill="x", expand=True)
        self.inspector.bind("<Configure>", lambda _e: self._refresh_inspector())

        wrap = ctk.CTkFrame(self, **card_kwargs(10))
        wrap.pack(fill="both", expand=True, padx=24, pady=(0, 8))

        cols = ("sel", "cat", "risk", "key", "reason")
        self.tree = ttk.Treeview(wrap, columns=cols, show="headings", style="PCMopping.Treeview")
        for cid, lbl, w, anc in [
            ("sel", "☑", 46, "center"),
            ("cat", "Catégorie", 220, "w"),
            ("risk", "Risque", 100, "center"),
            ("key", "Clé / Valeur Registre", 430, "w"),
            ("reason", "Raison", 380, "w"),
        ]:
            self.tree.heading(cid, text=lbl)
            self.tree.column(cid, width=_px(self.app, w), minwidth=_px(self.app, 42), anchor=anc, stretch=(cid in ("key", "reason")))

        self.tree.tag_configure("low", foreground=COLORS["text_primary"])
        self.tree.tag_configure("medium", foreground=COLORS["text_secondary"])

        attach_tree_scrollbars(wrap, self.tree)
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.tree.bind("<space>", self._on_space)

        self.ctx_menu = tk.Menu(self, tearoff=0, bg=COLORS["bg_sidebar"], fg=COLORS["text_primary"], activebackground=COLORS["bg_card_hover"], activeforeground=COLORS["text_primary"])
        self.ctx_menu.add_command(label="☑ Cocher / Décocher", command=self._toggle_selected_row)
        self.ctx_menu.add_command(label="Copier la clé Registre", command=self._copy_focused_key)

    def _start_scan(self):
        if self.reg_scanner.is_scanning:
            return
        self.tree.delete(*self.tree.get_children())
        self.iid_to_issue.clear()
        self._last_issue = None
        self.copy_key_btn.configure(state="disabled")
        self.scan_btn.configure(state="disabled")
        self.clean_btn.configure(state="disabled")
        self.reg_scanner.start_scan(include_mru=self.include_mru_var.get())
        self._poll()

    def _poll(self):
        if not self.winfo_exists():
            return
        self.status_lbl.configure(
            text=f"{self.reg_scanner.current_section}  •  {self.reg_scanner.keys_checked:,} clés inspectées  •  {len(self.reg_scanner.issues)} problèmes".replace(",", " ")
        )
        if self.reg_scanner.is_scanning:
            self.after(90, self._poll)
        else:
            self.scan_btn.configure(state="normal")
            self._render()

    def _render(self):
        self.tree.delete(*self.tree.get_children())
        self.iid_to_issue.clear()
        for idx, iss in enumerate(self.reg_scanner.issues):
            iid = str(idx)
            self.iid_to_issue[iid] = iss
            r_lbl = "Faible" if iss.risk == "low" else "Modéré"
            tag = "low" if iss.risk == "low" else "medium"
            self.tree.insert(
                "",
                "end",
                iid=iid,
                values=("☑" if iss.selected else "☐", iss.category, r_lbl, iss.full_key_path, iss.reason),
                tags=(tag,),
            )
        self.status_lbl.configure(
            text=f"Terminé en {self.reg_scanner.duration_sec} s — {self.reg_scanner.keys_checked:,} clés inspectées, {len(self.reg_scanner.issues)} anomalie(s).".replace(",", " ")
        )
        self._refresh_btn()

    def _on_click(self, event):
        if self.tree.identify("region", event.x, event.y) != "cell" or self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        iss = self.iid_to_issue.get(iid)
        if iss:
            iss.selected = not iss.selected
            self.tree.set(iid, "sel", "☑" if iss.selected else "☐")
            self._refresh_btn()
            return "break"

    def _on_space(self, _event=None):
        self._toggle_selected_row()
        return "break"

    def _toggle_selected_row(self):
        iid = self.tree.focus()
        iss = self.iid_to_issue.get(iid)
        if iss:
            iss.selected = not iss.selected
            self.tree.set(iid, "sel", "☑" if iss.selected else "☐")
            self._refresh_btn()

    def _on_select(self, _event=None):
        iid = self.tree.focus()
        iss = self.iid_to_issue.get(iid)
        self._last_issue = iss
        if iss:
            self.copy_key_btn.configure(state="normal")
            self._refresh_inspector()
        else:
            self.copy_key_btn.configure(state="disabled")

    def _refresh_inspector(self):
        if not self.winfo_exists() or not self._last_issue:
            return
        iss = self._last_issue
        avail = max(300, self.inspector.winfo_width() / max(1.0, getattr(self.app, "dpi_scale", 1.0)) - 150)
        max_chars = max(45, int(avail / 6.8))
        self.inspector_lbl.configure(text=truncate_middle(f"{iss.full_key_path}   •   {iss.reason}", max_chars))

    def _on_right_click(self, event):
        iid = self.tree.identify_row(event.y)
        if iid:
            self.tree.selection_set(iid)
            self.tree.focus(iid)
            self._on_select()
            self.ctx_menu.tk_popup(event.x_root, event.y_root)

    def _copy_focused_key(self):
        if self._last_issue:
            self.clipboard_clear()
            self.clipboard_append(self._last_issue.full_key_path)

    def _select_low_only(self):
        for iid, iss in self.iid_to_issue.items():
            iss.selected = iss.risk == "low"
            self.tree.set(iid, "sel", "☑" if iss.selected else "☐")
        self._refresh_btn()

    def _bulk(self, val: bool):
        for iid, iss in self.iid_to_issue.items():
            iss.selected = val
            self.tree.set(iid, "sel", "☑" if val else "☐")
        self._refresh_btn()

    def _refresh_btn(self):
        cnt = sum(1 for iss in self.reg_scanner.issues if iss.selected)
        allowed = not self.app.managed_policy.disable_registry_cleaning
        self.clean_btn.configure(
            state="normal" if cnt and allowed else "disabled",
            text=f"Corriger ({cnt} entrée(s))",
        )

    def _clean_selected(self):
        sel = [iss for iss in self.reg_scanner.issues if iss.selected]
        if not sel:
            return
        if self.app.managed_policy.disable_registry_cleaning:
            messagebox.showwarning(
                "Action restreinte",
                "Le nettoyage du Registre est désactivé sur ce poste.",
            )
            return
        backup = self.app.config_data.auto_backup_registry
        msg = f"Supprimer {len(sel)} entrée(s) orpheline(s) du Registre Windows ?"
        if backup:
            msg += "\n\nUne sauvegarde .reg sera créée automatiquement avant modification."
        if not messagebox.askyesno("Nettoyage du Registre", msg):
            return

        try:
            cleaned, errs, bpath = RegistryCleaner.clean_issues(
                sel,
                create_backup=backup,
                policy=self.app.managed_policy,
            )
        except PolicyConfigurationError as exc:
            messagebox.showwarning("Action restreinte", str(exc))
            return
        self.app.config_data.add_history_entry(
            action_type="Registre Windows",
            deleted_count=cleaned,
            freed_bytes=0,
            error_count=len(errs),
            detail=f"Sauvegarde : {os.path.basename(bpath)}" if bpath else "",
        )
        self.reg_scanner.issues = [iss for iss in self.reg_scanner.issues if iss not in sel or errs]
        if errs:
            messagebox.showwarning("Résultat partiel", f"{cleaned} entrée(s) nettoyée(s).\n{len(errs)} erreur(s) :\n" + "\n".join(errs[:6]))
        else:
            messagebox.showinfo("Registre nettoyé", f"{cleaned} entrée(s) supprimée(s).\nSauvegarde : {bpath or 'aucune'}")
        self._start_scan()


# ╔══════════════════════════════════════════════════════════════╗
# ║  3. OUTILS SYSTÈME (6 ONGLETS CHARGÉS À LA DEMANDE)          ║
# ╚══════════════════════════════════════════════════════════════╝


class ToolsPage(ctk.CTkFrame):
    """Suite d'outils système professionnels avec chargement paresseux des onglets."""

    def __init__(self, parent, app: Any):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._destroyed = threading.Event()
        self._ui_queue: queue.SimpleQueue = queue.SimpleQueue()
        self._poll_scheduled = False
        self._loaded_tabs: set = set()
        self._loading_count = 0
        self._job_seq = 0
        self._job_callbacks: Dict[int, Callable[[Any], None]] = {}

        self._startup_map: Dict[str, StartupItem] = {}
        self._prog_map: Dict[str, InstalledProgram] = {}
        self._ext_map: Dict[str, BrowserExtension] = {}
        self._task_map: Dict[str, ScheduledTaskInfo] = {}
        self._proc_map: Dict[str, ProcessInfo] = {}

        self._programs_cache: List[InstalledProgram] = []
        self._ext_cache: List[BrowserExtension] = []
        self._tasks_cache: List[ScheduledTaskInfo] = []

        self.shred_target_var = ctk.StringVar(value="")
        self.shred_passes_var = ctk.StringVar(value="3 passes (DoD 5220.22-M)")
        drives = get_local_drives()
        self.wipe_drive_var = ctk.StringVar(value=drives[0] if drives else "C:\\")
        self._wipe_cancel = threading.Event()
        self._wipe_running = False

        self._build()

    def destroy(self):
        self._destroyed.set()
        self._wipe_cancel.set()
        super().destroy()

    def _start_job(self, work: Callable[[], Any], apply: Callable[[Any], None], default: Any = None) -> None:
        """Lance work() dans un thread ; apply(résultat) s'exécute sur le thread UI.

        Le thread ne reçoit aucune référence à la page : si l'utilisateur quitte l'onglet avant
        la fin (schtasks peut prendre plusieurs secondes), la page n'est jamais libérée depuis
        le thread de travail, ce que Tkinter ne supporte pas.
        """
        self._job_seq += 1
        self._job_callbacks[self._job_seq] = apply
        threading.Thread(
            target=_tools_job_runner,
            args=(self._ui_queue, self._job_seq, work, default),
            daemon=True,
        ).start()

    def _dispatch_ui(self, fn: Callable[[], None]) -> None:
        """Enfile un callback pour exécution exclusive sur le thread UI principal."""
        if not self._destroyed.is_set():
            self._ui_queue.put(fn)

    def _ensure_polling(self) -> None:
        if not self._poll_scheduled and not self._destroyed.is_set():
            self._poll_scheduled = True
            self.after(40, self._poll_ui_queue)

    def _poll_ui_queue(self) -> None:
        self._poll_scheduled = False
        if self._destroyed.is_set() or not self.winfo_exists():
            return
        while True:
            try:
                fn = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                if isinstance(fn, tuple):  # résultat d'un _start_job
                    callback = self._job_callbacks.pop(fn[0], None)
                    if callback is not None:
                        callback(fn[1])
                else:
                    fn()
            except Exception:
                pass
        if (self._loading_count > 0 or self._wipe_running or not self._ui_queue.empty()) and not self._destroyed.is_set():
            self._poll_scheduled = True
            self.after(50, self._poll_ui_queue)

    def _build(self):
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=24, pady=(16, 6))
        ctk.CTkLabel(hdr, text="Outils Système", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w")
        ctk.CTkLabel(hdr, text="Démarrage, Programmes, Extensions navigateurs, Tâches planifiées, Broyeur / Espace libre & Processus.", font=FONTS["small"], text_color=COLORS["text_secondary"]).pack(anchor="w")

        self.tabs = ctk.CTkTabview(self, **_tabview_kwargs(), command=self._on_tab_change)
        self.tabs.pack(fill="both", expand=True, padx=24, pady=(6, 16))

        self._build_startup_tab(self.tabs.add("Démarrage"))
        self._build_uninstaller_tab(self.tabs.add("Programmes"))
        self._build_extensions_tab(self.tabs.add("Extensions"))
        self._build_tasks_tab(self.tabs.add("Tâches"))
        self._build_shredder_tab(self.tabs.add("Broyeur & Disque"))
        self._build_perf_tab(self.tabs.add("Processus & DNS"))

        self._loaded_tabs.add("Démarrage")
        self._load_startup()

    def _on_tab_change(self):
        name = self.tabs.get()
        if name in self._loaded_tabs:
            return
        self._loaded_tabs.add(name)
        if name == "Programmes":
            self._load_programs()
        elif name == "Extensions":
            self._load_extensions()
        elif name == "Tâches":
            self._load_tasks()
        elif name == "Processus & DNS":
            self._load_procs()

    # ── Tab 1 : Démarrage ──

    def _build_startup_tab(self, tab):
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.pack(fill="x", padx=10, pady=8)
        ctk.CTkButton(top, text="Supprimer l'entrée", width=148, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._delete_startup).pack(side="right")
        ctk.CTkButton(top, text="Actualiser", width=98, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._load_startup).pack(side="left", padx=(0, 6))
        ctk.CTkButton(top, text="Activer / Désactiver", width=155, height=32, corner_radius=7, **primary_btn_kwargs(), command=self._toggle_startup).pack(side="left", padx=4)
        ctk.CTkButton(top, text="Emplacement", width=116, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._open_startup_loc).pack(side="left", padx=4)
        self.startup_summary_lbl = ctk.CTkLabel(top, text="Chargement…", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.startup_summary_lbl.pack(side="right", padx=12)

        wrap = ctk.CTkFrame(tab, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.startup_tree = ttk.Treeview(wrap, columns=("state", "name", "loc", "cmd"), show="headings", style="PCMopping.Treeview")
        for cid, lbl, w, anc in [
            ("state", "État", 120, "center"),
            ("name", "Programme", 200, "w"),
            ("loc", "Emplacement", 265, "w"),
            ("cmd", "Commande / Chemin", 470, "w"),
        ]:
            self.startup_tree.heading(cid, text=lbl)
            self.startup_tree.column(cid, width=_px(self.app, w), minwidth=_px(self.app, 60), anchor=anc, stretch=(cid == "cmd"))
        attach_tree_scrollbars(wrap, self.startup_tree, padx=(0, 0), pady=(0, 0))
        self.startup_tree.bind("<Double-1>", lambda _e: self._open_startup_loc())

    def _load_startup(self):
        self._loading_count += 1
        self.startup_summary_lbl.configure(text="Chargement…")
        self._ensure_polling()

        self._start_job(get_startup_items, self._apply_startup_items, default=[])

    def _apply_startup_items(self, items: List[StartupItem]):
        self._loading_count = max(0, self._loading_count - 1)
        if not self.winfo_exists():
            return
        self.startup_tree.delete(*self.startup_tree.get_children())
        self._startup_map.clear()
        ghosts = 0
        for idx, it in enumerate(items):
            iid = f"st_{idx}"
            self._startup_map[iid] = it
            if not it.exists_on_disk:
                st_lbl = "Fantôme"
                ghosts += 1
            elif it.enabled:
                st_lbl = "Actif"
            else:
                st_lbl = "Désactivé"
            self.startup_tree.insert("", "end", iid=iid, values=(st_lbl, it.name, it.location_label, it.command))
        ghost_txt = f" • {ghosts} fantôme(s)" if ghosts else ""
        self.startup_summary_lbl.configure(text=f"{len(items)} entrée(s){ghost_txt}")

    def _toggle_startup(self):
        it = self._startup_map.get(self.startup_tree.focus())
        if not it:
            return
        ok, msg = toggle_startup_item(it, not it.enabled)
        if not ok:
            messagebox.showwarning("Action impossible", msg)
        self._load_startup()

    def _open_startup_loc(self):
        it = self._startup_map.get(self.startup_tree.focus())
        if it and it.exe_path:
            open_in_explorer(it.exe_path)

    def _delete_startup(self):
        it = self._startup_map.get(self.startup_tree.focus())
        if not it:
            return
        if messagebox.askyesno("Supprimer du démarrage", f"Supprimer définitivement l'entrée de démarrage '{it.name}' ?"):
            ok, msg = delete_startup_item(it)
            if not ok:
                messagebox.showwarning("Erreur", msg)
            self._load_startup()

    # ── Tab 2 : Désinstallateur ──

    def _build_uninstaller_tab(self, tab):
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.pack(fill="x", padx=10, pady=8)

        ctk.CTkButton(top, text="Purger orphelin", width=130, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._purge_orphan_program).pack(side="right", padx=(4, 0))
        ctk.CTkButton(top, text="Désinstaller", width=120, height=32, corner_radius=7, **primary_btn_kwargs(), command=self._uninstall_selected).pack(side="right", padx=4)
        ctk.CTkButton(top, text="Actualiser", width=96, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._load_programs).pack(side="right", padx=4)

        self.prog_search_var = ctk.StringVar(value="")
        ent = ctk.CTkEntry(
            top,
            placeholder_text="Filtrer les logiciels installés…",
            placeholder_text_color=COLORS["text_secondary"],
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            height=32,
        )
        ent.pack(side="left", fill="x", expand=True, padx=(0, 8))
        bind_entry_with_var(ent, self.prog_search_var, on_change=self._filter_programs)

        self.prog_summary_lbl = ctk.CTkLabel(tab, text="Ouvrez cet onglet ou cliquez Actualiser pour charger la liste.", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.prog_summary_lbl.pack(anchor="w", padx=12, pady=(0, 4))

        wrap = ctk.CTkFrame(tab, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.prog_tree = ttk.Treeview(wrap, columns=("name", "pub", "ver", "date", "size", "status"), show="headings", style="PCMopping.Treeview")
        for cid, lbl, w, anc in [
            ("name", "Programme", 270, "w"),
            ("pub", "Éditeur", 220, "w"),
            ("ver", "Version", 115, "center"),
            ("date", "Installé le", 110, "center"),
            ("size", "Taille est.", 95, "e"),
            ("status", "État", 105, "center"),
        ]:
            self.prog_tree.heading(cid, text=lbl)
            self.prog_tree.column(cid, width=_px(self.app, w), minwidth=_px(self.app, 60), anchor=anc, stretch=(cid == "name"))
        attach_tree_scrollbars(wrap, self.prog_tree, padx=(0, 0), pady=(0, 0))

    def _load_programs(self):
        self._loading_count += 1
        self.prog_summary_lbl.configure(text="Chargement des logiciels installés…")
        self._ensure_polling()

        self._start_job(get_installed_programs, self._apply_programs, default=[])

    def _apply_programs(self, progs: List[InstalledProgram]):
        self._loading_count = max(0, self._loading_count - 1)
        if not self.winfo_exists():
            return
        self._programs_cache = progs
        self._filter_programs()

    def _filter_programs(self):
        q = self.prog_search_var.get().strip().lower()
        self.prog_tree.delete(*self.prog_tree.get_children())
        self._prog_map.clear()
        orphans = 0
        shown = 0
        for idx, p in enumerate(self._programs_cache):
            if q and q not in p.name.lower() and q not in p.publisher.lower():
                continue
            shown += 1
            iid = f"pr_{idx}"
            self._prog_map[iid] = p
            sz = human_size(p.size_kb * 1024) if p.size_kb > 0 else "—"
            if p.is_orphaned:
                st = "Orphelin"
                orphans += 1
            else:
                st = "Installé"
            self.prog_tree.insert("", "end", iid=iid, values=(p.name, p.publisher, p.version, p.install_date, sz, st))
        total = len(self._programs_cache)
        orph_txt = f"  •  {orphans} entrée(s) orpheline(s)" if orphans else ""
        self.prog_summary_lbl.configure(text=f"{shown} / {total} programmes affichés{orph_txt}")

    def _uninstall_selected(self):
        p = self._prog_map.get(self.prog_tree.focus())
        if not p:
            return
        ok, msg = run_uninstaller(p)
        if not ok:
            messagebox.showwarning("Désinstallation", msg)

    def _purge_orphan_program(self):
        p = self._prog_map.get(self.prog_tree.focus())
        if not p:
            return
        if messagebox.askyesno("Purger l'entrée Registre", f"Supprimer l'entrée de liste de '{p.name}' du Registre Windows ?\n(Ceci ne lance pas de désinstalleur, utile pour les restes déjà supprimés.)"):
            ok, msg = remove_program_registry_entry(p)
            if ok:
                self._load_programs()
            else:
                messagebox.showwarning("Erreur", msg)

    # ── Tab 3 : Extensions Navigateurs ──

    def _build_extensions_tab(self, tab):
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.pack(fill="x", padx=10, pady=8)

        ctk.CTkButton(top, text="Emplacement", width=116, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._open_ext_loc).pack(side="right", padx=(4, 0))
        ctk.CTkButton(top, text="Actualiser", width=98, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._load_extensions).pack(side="right", padx=4)

        self.ext_search_var = ctk.StringVar(value="")
        ent = ctk.CTkEntry(
            top,
            placeholder_text="Filtrer par extension ou navigateur…",
            placeholder_text_color=COLORS["text_secondary"],
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            height=32,
        )
        ent.pack(side="left", fill="x", expand=True, padx=(0, 8))
        bind_entry_with_var(ent, self.ext_search_var, on_change=self._filter_extensions)

        self.ext_summary_lbl = ctk.CTkLabel(tab, text="Inspecteur d'extensions (Edge, Chrome, Brave, Opera, Vivaldi, Firefox).", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.ext_summary_lbl.pack(anchor="w", padx=12, pady=(0, 4))

        wrap = ctk.CTkFrame(tab, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.ext_tree = ttk.Treeview(wrap, columns=("browser", "profile", "name", "version", "state", "desc"), show="headings", style="PCMopping.Treeview")
        for cid, lbl, w, anc in [
            ("browser", "Navigateur", 145, "w"),
            ("profile", "Profil", 110, "w"),
            ("name", "Extension", 240, "w"),
            ("version", "Version", 95, "center"),
            ("state", "État", 95, "center"),
            ("desc", "Description", 360, "w"),
        ]:
            self.ext_tree.heading(cid, text=lbl)
            self.ext_tree.column(cid, width=_px(self.app, w), minwidth=_px(self.app, 55), anchor=anc, stretch=(cid == "desc"))
        attach_tree_scrollbars(wrap, self.ext_tree, padx=(0, 0), pady=(0, 0))
        self.ext_tree.bind("<Double-1>", lambda _e: self._open_ext_loc())

    def _load_extensions(self):
        self._loading_count += 1
        self.ext_summary_lbl.configure(text="Chargement des extensions…")
        self._ensure_polling()

        self._start_job(get_browser_extensions, self._apply_extensions, default=[])

    def _apply_extensions(self, exts: List[BrowserExtension]):
        self._loading_count = max(0, self._loading_count - 1)
        if not self.winfo_exists():
            return
        self._ext_cache = exts
        self._filter_extensions()

    def _filter_extensions(self):
        q = self.ext_search_var.get().strip().lower()
        self.ext_tree.delete(*self.ext_tree.get_children())
        self._ext_map.clear()
        shown = 0
        for idx, ex in enumerate(self._ext_cache):
            if q and q not in ex.name.lower() and q not in ex.browser.lower() and q not in ex.description.lower():
                continue
            shown += 1
            iid = f"ex_{idx}"
            self._ext_map[iid] = ex
            self.ext_tree.insert(
                "",
                "end",
                iid=iid,
                values=(ex.browser, ex.profile, ex.name, ex.version, "Actif" if ex.enabled else "Désactivé", ex.description or "—"),
            )
        self.ext_summary_lbl.configure(text=f"{shown} / {len(self._ext_cache)} extension(s) détectée(s) (double-clic pour ouvrir le dossier)")

    def _open_ext_loc(self):
        ex = self._ext_map.get(self.ext_tree.focus())
        if ex and ex.path:
            open_in_explorer(ex.path)

    # ── Tab 4 : Tâches Planifiées ──

    def _build_tasks_tab(self, tab):
        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.pack(fill="x", padx=10, pady=8)

        ctk.CTkButton(top, text="Actualiser", width=98, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._load_tasks).pack(side="left", padx=(0, 6))
        ctk.CTkButton(top, text="Activer / Désactiver", width=155, height=32, corner_radius=7, **primary_btn_kwargs(), command=self._toggle_task).pack(side="left", padx=4)

        self.include_ms_tasks_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(top, text="Inclure tâches Microsoft", variable=self.include_ms_tasks_var, font=FONTS["small"], **checkbox_kwargs(), command=self._load_tasks).pack(side="left", padx=12)

        self.task_summary_lbl = ctk.CTkLabel(top, text="", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.task_summary_lbl.pack(side="right", padx=8)

        wrap = ctk.CTkFrame(tab, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.task_tree = ttk.Treeview(wrap, columns=("state", "name", "next", "path", "cmd"), show="headings", style="PCMopping.Treeview")
        for cid, lbl, w, anc in [
            ("state", "État", 110, "center"),
            ("name", "Tâche", 210, "w"),
            ("next", "Prochaine exécution", 150, "center"),
            ("path", "Chemin tâche", 240, "w"),
            ("cmd", "Action / Commande", 380, "w"),
        ]:
            self.task_tree.heading(cid, text=lbl)
            self.task_tree.column(cid, width=_px(self.app, w), minwidth=_px(self.app, 60), anchor=anc, stretch=(cid == "cmd"))
        attach_tree_scrollbars(wrap, self.task_tree, padx=(0, 0), pady=(0, 0))

    def _load_tasks(self):
        self._loading_count += 1
        self.task_summary_lbl.configure(text="Chargement…")
        inc_ms = self.include_ms_tasks_var.get()
        self._ensure_polling()

        self._start_job(lambda: get_scheduled_tasks_list(include_microsoft=inc_ms), self._apply_tasks, default=[])

    def _apply_tasks(self, tasks: List[ScheduledTaskInfo]):
        self._loading_count = max(0, self._loading_count - 1)
        if not self.winfo_exists():
            return
        self._tasks_cache = tasks
        self.task_tree.delete(*self.task_tree.get_children())
        self._task_map.clear()
        for idx, t in enumerate(tasks):
            iid = f"tk_{idx}"
            self._task_map[iid] = t
            self.task_tree.insert(
                "",
                "end",
                iid=iid,
                values=("Actif" if t.enabled else "Désactivé", t.name, t.next_run, t.task_path, t.command or "—"),
            )
        self.task_summary_lbl.configure(text=f"{len(tasks)} tâche(s)")

    def _toggle_task(self):
        t = self._task_map.get(self.task_tree.focus())
        if not t:
            return
        ok, msg = set_scheduled_task_enabled(t.task_path, not t.enabled)
        if not ok:
            messagebox.showwarning("Action impossible", msg)
        self._load_tasks()

    # ── Tab 5 : Broyeur sécurisé & Nettoyeur d'espace libre ──

    def _build_shredder_tab(self, tab):
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=14, pady=12)

        # Carte 1 : Broyeur de fichiers / dossiers
        c1 = ctk.CTkFrame(scroll, fg_color=COLORS["bg_dark"], corner_radius=10, border_width=1, border_color=COLORS["border"])
        c1.pack(fill="x", pady=(0, 14))
        inner = ctk.CTkFrame(c1, fg_color="transparent")
        inner.pack(fill="x", padx=18, pady=16)

        ctk.CTkLabel(inner, text="Broyeur sécurisé de fichiers (Effacement irréversible)", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w")
        ctk.CTkLabel(
            inner,
            text="Réécrit intégralement le contenu des fichiers sensibles (octets aléatoires / 0xFF / zéros) et obfusque le nom avant suppression.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            wraplength=680,
            justify="left",
        ).pack(anchor="w", pady=(4, 12))

        row = ctk.CTkFrame(inner, fg_color="transparent")
        row.pack(fill="x", pady=(0, 10))
        ctk.CTkButton(row, text="Dossier…", width=102, height=36, corner_radius=7, **secondary_btn_kwargs(), command=lambda: self._pick_shred(True)).pack(side="right", padx=(4, 0))
        ctk.CTkButton(row, text="Fichier…", width=102, height=36, corner_radius=7, **secondary_btn_kwargs(), command=lambda: self._pick_shred(False)).pack(side="right", padx=4)
        self.shred_entry = ctk.CTkEntry(
            row,
            placeholder_text="Chemin du fichier ou du dossier à détruire…",
            placeholder_text_color=COLORS["text_secondary"],
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            height=36,
        )
        self.shred_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        bind_entry_with_var(self.shred_entry, self.shred_target_var)

        opt = ctk.CTkFrame(inner, fg_color="transparent")
        opt.pack(fill="x", pady=(2, 12))
        ctk.CTkLabel(opt, text="Niveau d'effacement :", font=FONTS["small"], text_color=COLORS["text_secondary"]).pack(side="left", padx=(0, 10))
        ctk.CTkOptionMenu(
            opt,
            variable=self.shred_passes_var,
            values=["1 passe rapide", "3 passes (DoD 5220.22-M)", "7 passes (Renforcé)"],
            width=220,
            height=32,
            **optionmenu_kwargs(),
        ).pack(side="left")

        self.shred_pb = ctk.CTkProgressBar(inner, height=6, progress_color=COLORS["primary"], fg_color=COLORS["border"], corner_radius=3)
        self.shred_pb.pack(fill="x", pady=(0, 6))
        self.shred_pb.set(0)

        self.shred_status = ctk.CTkLabel(inner, text="En attente.", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.shred_status.pack(anchor="w", pady=(0, 12))

        self.shred_btn = ctk.CTkButton(
            inner,
            text="Détruire définitivement",
            height=38,
            width=230,
            font=FONTS["small_bold"],
            corner_radius=7,
            **primary_btn_kwargs(),
            command=self._run_shred,
        )
        self.shred_btn.pack(anchor="w")

        # Carte 2 : Effacement de l'espace libre (Drive Wiper - Free Space Only)
        c2 = ctk.CTkFrame(scroll, fg_color=COLORS["bg_dark"], corner_radius=10, border_width=1, border_color=COLORS["border"])
        c2.pack(fill="x")
        w_in = ctk.CTkFrame(c2, fg_color="transparent")
        w_in.pack(fill="x", padx=18, pady=16)

        ctk.CTkLabel(w_in, text="Nettoyeur d'espace libre du disque (Free Space Wiper)", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w")
        ctk.CTkLabel(
            w_in,
            text="Réécrit uniquement les secteurs libres (avec réserve de sécurité de 256 Mo) afin d'empêcher la récupération d'anciens fichiers supprimés. N'affecte aucun fichier existant.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            wraplength=680,
            justify="left",
        ).pack(anchor="w", pady=(4, 12))

        w_row = ctk.CTkFrame(w_in, fg_color="transparent")
        w_row.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(w_row, text="Lecteur cible :", font=FONTS["small"], text_color=COLORS["text_secondary"]).pack(side="left", padx=(0, 10))
        drives = get_local_drives() or ["C:\\"]
        ctk.CTkOptionMenu(w_row, variable=self.wipe_drive_var, values=drives, width=110, height=32, **optionmenu_kwargs()).pack(side="left", padx=(0, 12))

        self.wipe_btn = ctk.CTkButton(w_row, text="Nettoyer l'espace libre", width=200, height=34, font=FONTS["small_bold"], corner_radius=7, **secondary_btn_kwargs(), command=self._toggle_wipe_free)
        self.wipe_btn.pack(side="left")

        self.wipe_pb = ctk.CTkProgressBar(w_in, height=6, progress_color=COLORS["primary"], fg_color=COLORS["border"], corner_radius=3)
        self.wipe_pb.pack(fill="x", pady=(0, 6))
        self.wipe_pb.set(0)

        self.wipe_status = ctk.CTkLabel(w_in, text="Prêt (aucun fichier existant ne sera modifié).", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.wipe_status.pack(anchor="w")

    def _pick_shred(self, is_dir: bool):
        p = filedialog.askdirectory(title="Choisir un dossier à broyer") if is_dir else filedialog.askopenfilename(title="Choisir un fichier à broyer")
        if p:
            self.shred_target_var.set(p)

    def _run_shred(self):
        target = self.shred_target_var.get().strip()
        if not target or not os.path.exists(target):
            messagebox.showwarning("Cible invalide", "Sélectionnez un fichier ou dossier existant.")
            return
        passes = 1 if "1" in self.shred_passes_var.get() else (7 if "7" in self.shred_passes_var.get() else 3)
        try:
            self.app.managed_policy.check_deletion_mode(f"shred{passes}")
        except PolicyConfigurationError as exc:
            messagebox.showwarning("Action restreinte", str(exc))
            return
        if not messagebox.askyesno(
            "Destruction irréversible",
            f"ATTENTION : '{target}' sera réécrit ({passes} passe(s)) puis détruit définitivement.\nAucune récupération ne sera possible.\n\nContinuer ?",
        ):
            return
        self.shred_btn.configure(state="disabled")
        self.shred_pb.set(0)
        self._loading_count += 1
        self._ensure_polling()

        def _worker():
            def cb(cur, tot, fp):
                self._dispatch_ui(lambda c=cur, t=tot, path=fp: (self.shred_pb.set(c / max(1, t)), self.shred_status.configure(text=f"Broyage {c}/{t} : {os.path.basename(path)}")))

            try:
                deleted, freed, errs = audited_operation(
                    "secure_shred",
                    target,
                    lambda: shred_path(target, passes=passes, progress_cb=cb),
                    risk="high",
                    details=f"{passes} passe(s)",
                )
            except AuditRecordAfterOperationError as exc:
                deleted, freed, errs = exc.operation_result
                errs = [*errs, str(exc)]
            except (AuditLogError, OSError, RuntimeError) as exc:
                deleted, freed, errs = 0, 0, [str(exc)]
            if errs and deleted:
                try:
                    append_audit_event(
                        "secure_shred",
                        "partial",
                        target_path=target,
                        risk="high",
                        details="; ".join(errs[:5]),
                    )
                except AuditLogError as exc:
                    errs.append(f"Résultat partiel non inscrit dans le journal d'audit : {exc}")
            self.app.config_data.add_history_entry("Broyeur sécurisé", deleted, freed, len(errs), f"{passes} passe(s) — {os.path.basename(target)}")
            self._dispatch_ui(lambda: self._on_shred_done(deleted, freed, errs))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_shred_done(self, deleted: int, freed: int, errs: List[str]):
        self._loading_count = max(0, self._loading_count - 1)
        if not self.winfo_exists():
            return
        self.shred_btn.configure(state="normal")
        self.shred_pb.set(1.0)
        if errs:
            self.shred_status.configure(text=f"{deleted} broyés ({human_size(freed)}), {len(errs)} erreur(s) : {errs[0]}", text_color=COLORS["text_secondary"])
        else:
            self.shred_status.configure(text=f"{deleted} fichier(s) broyé(s) définitivement ({human_size(freed)}).", text_color=COLORS["text_primary"])
            self.shred_target_var.set("")

    def _toggle_wipe_free(self):
        if self._wipe_running:
            self._wipe_cancel.set()
            self.wipe_status.configure(text="Annulation en cours et suppression du fichier temporaire…")
            return
        try:
            self.app.managed_policy.check_deletion_mode("free_space")
        except PolicyConfigurationError as exc:
            messagebox.showwarning("Action restreinte", str(exc))
            return
        drv = self.wipe_drive_var.get().strip()
        if not drv or not os.path.exists(drv):
            messagebox.showwarning("Lecteur invalide", "Sélectionnez un lecteur existant.")
            return
        if not messagebox.askyesno(
            "Nettoyer l'espace libre",
            f"Réécrire l'espace libre du lecteur {drv} avec des zéros ?\n\nCette opération peut prendre plusieurs minutes selon l'espace libre disponible. Une réserve de 256 Mo est toujours conservée.",
        ):
            return
        self._wipe_cancel.clear()
        self._wipe_running = True
        self.wipe_pb.set(0)
        self.wipe_btn.configure(text="Annuler l'effacement")
        self._ensure_polling()

        def _worker():
            def cb(cur, tot, msg):
                self._dispatch_ui(lambda c=cur, t=tot, m=msg: (self.wipe_pb.set(c / max(1, t)), self.wipe_status.configure(text=f"{m} ({human_size(c)} / {human_size(t)})")))

            try:
                written, msg = audited_operation(
                    "free_space_wipe",
                    drv,
                    lambda: wipe_free_space(drv, cancel_event=self._wipe_cancel, progress_cb=cb),
                    risk="high",
                    details="Effacement de l'espace libre uniquement",
                )
            except AuditRecordAfterOperationError as exc:
                written, msg = exc.operation_result
                msg = f"{msg} Le journal final n'a pas pu être écrit : {exc}"
            except (AuditLogError, OSError, RuntimeError) as exc:
                written, msg = 0, str(exc)
            self.app.config_data.add_history_entry("Effacement espace libre", 1 if written else 0, written, 0, drv)
            self._dispatch_ui(lambda: self._on_wipe_done(written, msg))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_wipe_done(self, written: int, msg: str):
        self._wipe_running = False
        if not self.winfo_exists():
            return
        self.wipe_btn.configure(text="Nettoyer l'espace libre")
        self.wipe_pb.set(1.0 if written else 0.0)
        self.wipe_status.configure(text=msg, text_color=COLORS["text_primary"])

    # ── Tab 6 : Processus & Réseau ──

    def _build_perf_tab(self, tab):
        top1 = ctk.CTkFrame(tab, fg_color="transparent")
        top1.pack(fill="x", padx=10, pady=(8, 4))
        self.perf_lbl = ctk.CTkLabel(top1, text="CPU : —   •   RAM : —", font=FONTS["small_bold"], text_color=COLORS["text_primary"])
        self.perf_lbl.pack(side="left")

        top2 = ctk.CTkFrame(tab, fg_color="transparent")
        top2.pack(fill="x", padx=10, pady=(0, 8))
        ctk.CTkButton(top2, text="Actualiser", width=98, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._load_procs).pack(side="left", padx=(0, 6))
        ctk.CTkButton(top2, text="Vider cache DNS", width=135, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._flush_dns).pack(side="left", padx=4)
        ctk.CTkButton(top2, text="Emplacement", width=116, height=32, corner_radius=7, **secondary_btn_kwargs(), command=self._open_proc_loc).pack(side="left", padx=4)
        ctk.CTkButton(top2, text="Terminer processus", width=155, height=32, corner_radius=7, **primary_btn_kwargs(), command=self._kill_proc).pack(side="right")

        wrap = ctk.CTkFrame(tab, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=10, pady=(0, 8))
        self.proc_tree = ttk.Treeview(wrap, columns=("pid", "name", "ram", "cpu", "state", "exe"), show="headings", style="PCMopping.Treeview")
        for cid, lbl, w, anc in [
            ("pid", "PID", 75, "center"),
            ("name", "Processus", 210, "w"),
            ("ram", "RAM (Mo)", 100, "e"),
            ("cpu", "CPU %", 80, "e"),
            ("state", "Protection", 115, "center"),
            ("exe", "Exécutable", 460, "w"),
        ]:
            self.proc_tree.heading(cid, text=lbl)
            self.proc_tree.column(cid, width=_px(self.app, w), minwidth=_px(self.app, 55), anchor=anc, stretch=(cid == "exe"))
        attach_tree_scrollbars(wrap, self.proc_tree, padx=(0, 0), pady=(0, 0))
        self.proc_tree.bind("<Double-1>", lambda _e: self._open_proc_loc())

    def _load_procs(self):
        self._loading_count += 1
        self._ensure_polling()

        self._start_job(_collect_process_snapshot, lambda snap: self._apply_procs(*snap), default=(None, None, []))

    def _apply_procs(self, cpu, vm, procs: List[ProcessInfo]):
        self._loading_count = max(0, self._loading_count - 1)
        if not self.winfo_exists():
            return
        if cpu is not None and vm is not None:
            self.perf_lbl.configure(text=f"CPU : {cpu:.1f} %   •   RAM : {human_size(vm.used)} / {human_size(vm.total)} ({vm.percent:.0f} %)   •   {len(procs)} processus")
        self.proc_tree.delete(*self.proc_tree.get_children())
        self._proc_map.clear()
        for idx, p in enumerate(procs):
            iid = f"px_{idx}"
            self._proc_map[iid] = p
            prot = "Système" if p.is_critical else "Standard"
            self.proc_tree.insert("", "end", iid=iid, values=(p.pid, p.name, f"{p.mem_mb:.1f} Mo", f"{p.cpu_pct:.1f}", prot, p.exe or "—"))

    def _open_proc_loc(self):
        p = self._proc_map.get(self.proc_tree.focus())
        if p and p.exe:
            open_in_explorer(p.exe)

    def _kill_proc(self):
        p = self._proc_map.get(self.proc_tree.focus())
        if not p:
            return
        if p.is_critical:
            messagebox.showwarning("Processus protégé", f"{p.name} est un processus système critique.")
            return
        if messagebox.askyesno("Arrêter le processus", f"Terminer '{p.name}' (PID {p.pid}) ?"):
            ok, msg = terminate_process(p.pid)
            if not ok:
                messagebox.showwarning("Erreur", msg)
            self._load_procs()

    def _flush_dns(self):
        ok, out = flush_dns_cache()
        self.app.config_data.add_history_entry("Cache DNS", 1 if ok else 0, 0, 0 if ok else 1, "ipconfig /flushdns")
        if ok:
            messagebox.showinfo("Cache DNS vidé", out)
        else:
            messagebox.showwarning("Échec Flush DNS", out)


# ╔══════════════════════════════════════════════════════════════╗
# ║  4. PARAMÈTRES, APPARENCE, PLANIFICATION & EXCLUSIONS        ║
# ╚══════════════════════════════════════════════════════════════╝


class SettingsPage(ctk.CTkFrame):

    def __init__(self, parent, app: Any):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.cat_vars: Dict[str, ctk.BooleanVar] = {}
        self._build()

    def _build(self):
        scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["scrollbar"],
            scrollbar_button_hover_color=COLORS["text_muted"],
        )
        scroll.pack(fill="both", expand=True, padx=28, pady=18)

        ctk.CTkLabel(scroll, text="Paramètres, Apparence & Exclusions", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(4, 14))

        # ── Apparence Monochrome (Sombre / Clair) ──
        theme_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        theme_card.pack(fill="x", pady=(0, 14))
        th_in = ctk.CTkFrame(theme_card, fg_color="transparent")
        th_in.pack(fill="x", padx=18, pady=12)

        ctk.CTkLabel(th_in, text="Apparence monochrome", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(side="left")
        cur_label = "Clair (Blanc / Gris)" if get_theme_mode() == "light" else "Sombre (Noir / Gris)"
        self.theme_seg = ctk.CTkSegmentedButton(
            th_in,
            values=["Sombre (Noir / Gris)", "Clair (Blanc / Gris)"],
            selected_color=COLORS["border_strong"],
            selected_hover_color=COLORS["border_strong"],
            unselected_color=COLORS["bg_sidebar"],
            unselected_hover_color=COLORS["bg_card"],
            fg_color=COLORS["bg_sidebar"],
            text_color=COLORS["text_primary"],
            font=FONTS["small_bold"],
            command=self._on_theme_pick,
        )
        self.theme_seg.set(cur_label)
        self.theme_seg.pack(side="right")

        cfg = self.app.config_data
        thresh_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        thresh_card.pack(fill="x", pady=(0, 14))
        ti = ctk.CTkFrame(thresh_card, fg_color="transparent")
        ti.pack(fill="x", padx=18, pady=14)

        ctk.CTkLabel(ti, text="Seuils & Comportement", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(0, 10))

        self.unused_var = ctk.StringVar(value=str(cfg.unused_days))
        self.large_var = ctk.StringVar(value=str(cfg.large_file_mb))
        self.installer_var = ctk.StringVar(value=str(cfg.old_installer_days))
        self.quarantine_retention_var = ctk.StringVar(value=str(cfg.quarantine_retention_days))
        self.audit_retention_var = ctk.StringVar(value=str(cfg.audit_retention_days))
        self.dup_var = ctk.BooleanVar(value=cfg.detect_duplicates)
        self.empty_dir_var = ctk.BooleanVar(value=cfg.detect_empty_dirs)
        self.remnants_var = ctk.BooleanVar(value=cfg.detect_app_remnants)
        self.trash_var = ctk.BooleanVar(value=cfg.use_trash)
        self.reg_backup_var = ctk.BooleanVar(value=cfg.auto_backup_registry)

        grid = ctk.CTkFrame(ti, fg_color="transparent")
        grid.pack(fill="x", pady=(0, 8))
        for r, (lbl, var) in enumerate(
            [
                ("Fichiers considérés inutilisés après (jours) :", self.unused_var),
                ("Seuil des gros fichiers oubliés (Mo) :", self.large_var),
                ("Anciens installateurs Téléchargements (jours) :", self.installer_var),
                ("Rétention de la quarantaine (jours, 1–365) :", self.quarantine_retention_var),
                ("Rétention du journal d'audit (jours, 1–365) :", self.audit_retention_var),
            ]
        ):
            ctk.CTkLabel(grid, text=lbl, font=FONTS["body"], text_color=COLORS["text_secondary"]).grid(row=r, column=0, sticky="w", pady=4)
            entry = ctk.CTkEntry(grid, textvariable=var, width=90, fg_color=COLORS["bg_input"], border_color=COLORS["border"], text_color=COLORS["text_primary"])
            entry.grid(row=r, column=1, padx=14, pady=4, sticky="w")
            if "quarantaine" in lbl.lower() and self.app.managed_policy.quarantine_retention_days is not None:
                entry.configure(state="disabled")
            if "audit" in lbl.lower() and self.app.managed_policy.audit_retention_days is not None:
                entry.configure(state="disabled")

        for txt, var in [
            ("Détecter les doublons exacts par empreinte SHA-256", self.dup_var),
            ("Détecter les dossiers complètement vides", self.empty_dir_var),
            ("Détecter les résidus AppData potentiels (avancé)", self.remnants_var),
            ("Envoyer vers la Corbeille Windows par défaut (réversible)", self.trash_var),
            ("Sauvegarder automatiquement le Registre (.reg) avant nettoyage", self.reg_backup_var),
        ]:
            ctk.CTkCheckBox(ti, text=txt, variable=var, font=FONTS["body"], **checkbox_kwargs(), command=self._save_settings).pack(anchor="w", pady=3)

        ctk.CTkButton(ti, text="Enregistrer les seuils", width=180, height=34, font=FONTS["small_bold"], corner_radius=7, **primary_btn_kwargs(), command=self._save_settings).pack(anchor="w", pady=(10, 0))

        policy = self.app.managed_policy
        if policy.configured or self.app.policy_error:
            policy_card = ctk.CTkFrame(scroll, **card_kwargs(10))
            policy_card.pack(fill="x", pady=(0, 14))
            policy_inner = ctk.CTkFrame(policy_card, fg_color="transparent")
            policy_inner.pack(fill="x", padx=18, pady=14)
            ctk.CTkLabel(
                policy_inner,
                text="Restrictions système détectées",
                font=FONTS["subheading"],
                text_color=COLORS["text_primary"],
            ).pack(anchor="w", pady=(0, 5))
            policy_rules = []
            if policy.require_quarantine:
                policy_rules.append("quarantaine obligatoire")
            if policy.disable_permanent_delete:
                policy_rules.append("suppression définitive désactivée")
            if policy.disable_secure_wipe:
                policy_rules.append("broyage sécurisé désactivé")
            if policy.disable_auto_clean:
                policy_rules.append("nettoyage automatique désactivé")
            if policy.disable_registry_cleaning:
                policy_rules.append("nettoyage du Registre désactivé")
            if policy.disabled_categories:
                policy_rules.append(f"{len(policy.disabled_categories)} catégorie(s) de scan désactivée(s)")
            notice = self.app.policy_error or ("Règles actives : " + ", ".join(policy_rules))
            ctk.CTkLabel(
                policy_inner,
                text=notice,
                font=FONTS["small"],
                text_color=COLORS["text_secondary"],
                justify="left",
                wraplength=800,
            ).pack(anchor="w")

        # ── Conseiller local ──
        ai_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        ai_card.pack(fill="x", pady=(0, 14))
        ai_inner = ctk.CTkFrame(ai_card, fg_color="transparent")
        ai_inner.pack(fill="x", padx=18, pady=14)
        ctk.CTkLabel(
            ai_inner,
            text="Conseiller local de fichiers",
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 4))
        ctk.CTkLabel(
            ai_inner,
            text=(
                "Les recommandations sont calculées immédiatement, hors ligne, à partir de règles explicables. "
                "Aucun modèle externe ni service réseau n'est utilisé. L'indice est heuristique, pas une probabilité ; "
                "vérifiez toujours les fichiers avant de les supprimer."
            ),
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            justify="left",
            wraplength=800,
        ).pack(anchor="w", pady=(0, 8))

        # ── Planification Windows (Task Scheduler) ──
        sched_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        sched_card.pack(fill="x", pady=(0, 14))
        si = ctk.CTkFrame(sched_card, fg_color="transparent")
        si.pack(fill="x", padx=18, pady=14)
        ctk.CTkLabel(si, text="Nettoyage automatique planifié (Planificateur Windows)", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(0, 6))
        self.sched_lbl = ctk.CTkLabel(si, text="", font=FONTS["small"], text_color=COLORS["text_secondary"])
        self.sched_lbl.pack(anchor="w", pady=(0, 8))
        sbtns = ctk.CTkFrame(si, fg_color="transparent")
        sbtns.pack(anchor="w")
        ctk.CTkButton(sbtns, text="Activer chaque semaine (10h)", width=210, height=32, corner_radius=7, font=FONTS["small_bold"], **primary_btn_kwargs(), command=lambda: self._set_sched(True)).pack(side="left", padx=(0, 8))
        ctk.CTkButton(sbtns, text="Désactiver la planification", width=185, height=32, corner_radius=7, font=FONTS["small"], **secondary_btn_kwargs(), command=lambda: self._set_sched(False)).pack(side="left")
        self._refresh_sched_lbl()

        # ── Catégories (grille légère à 2 colonnes dans une seule carte) ──
        hdr_cat = ctk.CTkFrame(scroll, fg_color="transparent")
        hdr_cat.pack(fill="x", pady=(6, 8))
        ctk.CTkLabel(hdr_cat, text=f"Catégories analysées ({len(CATEGORIES)})", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(side="left")
        ctk.CTkButton(hdr_cat, text="Tout activer", width=104, height=28, font=FONTS["tiny"], corner_radius=6, **secondary_btn_kwargs(), command=lambda: self._bulk_cats(True)).pack(side="right", padx=3)
        ctk.CTkButton(hdr_cat, text="Sans risque seul.", width=124, height=28, font=FONTS["tiny"], corner_radius=6, **secondary_btn_kwargs(), command=self._safe_cats_only).pack(side="right", padx=3)

        cats_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        cats_card.pack(fill="x", pady=(0, 6))
        cats_grid = ctk.CTkFrame(cats_card, fg_color="transparent")
        cats_grid.pack(fill="x", padx=14, pady=10)
        cats_grid.columnconfigure((0, 1), weight=1, uniform="setcat")

        risk_meta = {"low": "Faible", "medium": "Modéré", "high": "Vérifier"}
        for idx, cat in enumerate(CATEGORIES):
            r, c = divmod(idx, 2)
            cell = ctk.CTkFrame(cats_grid, fg_color="transparent")
            cell.grid(row=r, column=c, sticky="ew", padx=6, pady=4)
            v = ctk.BooleanVar(value=cfg.is_category_enabled(cat.id))
            self.cat_vars[cat.id] = v
            r_lbl = risk_meta.get(cat.risk, cat.risk)
            checkbox = ctk.CTkCheckBox(cell, text=f"{cat.name}  [{r_lbl}]", variable=v, font=FONTS["small_bold"], **checkbox_kwargs(), command=self._save_settings)
            checkbox.pack(anchor="w")
            if cat.id in self.app.managed_policy.disabled_categories:
                checkbox.configure(state="disabled")
            ctk.CTkLabel(cell, text=cat.description, font=FONTS["tiny"], text_color=COLORS["text_muted"], anchor="w", justify="left", wraplength=330).pack(anchor="w", padx=(28, 0), pady=(1, 0))

        # ── Exclusions ──
        excl_hdr = ctk.CTkFrame(scroll, fg_color="transparent")
        excl_hdr.pack(fill="x", pady=(18, 8))
        ctk.CTkLabel(excl_hdr, text="Liste blanche (chemins exclus)", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(side="left")
        ctk.CTkButton(excl_hdr, text="+ Dossier", width=96, height=30, font=FONTS["tiny"], corner_radius=6, **primary_btn_kwargs(), command=self._add_excl_dir).pack(side="right", padx=3)
        ctk.CTkButton(excl_hdr, text="+ Fichier", width=96, height=30, font=FONTS["tiny"], corner_radius=6, **secondary_btn_kwargs(), command=self._add_excl_file).pack(side="right", padx=3)

        self.excl_container = ctk.CTkFrame(scroll, fg_color="transparent")
        self.excl_container.pack(fill="x")
        self._render_exclusions()

        # ── Environnement & Droits ──
        ctk.CTkLabel(scroll, text="Environnement & Privilèges", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(20, 8))
        deps = [
            ("customtkinter", True, "Interface graphique moderne"),
            ("psutil", HAS_PSUTIL, "Métriques disques, CPU, RAM et processus"),
            ("send2trash", HAS_SEND2TRASH, "Suppression réversible vers la Corbeille"),
            ("Droits Administrateur", is_admin(), "Nécessaires pour Windows Update, Prefetch, HKLM"),
        ]
        env_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        env_card.pack(fill="x", pady=(0, 8))
        for name, ok, desc in deps:
            inner = ctk.CTkFrame(env_card, fg_color="transparent")
            inner.pack(fill="x", padx=14, pady=6)
            ctk.CTkLabel(inner, text="Actif" if ok else "Inactif", font=FONTS["small_bold"], text_color=COLORS["text_primary"] if ok else COLORS["text_muted"]).pack(side="right", padx=(10, 0))
            ctk.CTkLabel(inner, text=name, font=FONTS["small_bold"], text_color=COLORS["text_primary"]).pack(side="left")
            ctk.CTkLabel(inner, text=desc, font=FONTS["tiny"], text_color=COLORS["text_muted"]).pack(side="right")

        if not is_admin():
            ctk.CTkButton(scroll, text="Relancer PCMopping en Administrateur", height=36, corner_radius=7, font=FONTS["small_bold"], **secondary_btn_kwargs(), command=self._elevate).pack(anchor="w", pady=10)

    def _on_theme_pick(self, label: str):
        mode = "light" if "Clair" in label else "dark"
        if mode != get_theme_mode():
            self.app.set_ui_theme(mode)

    def _elevate(self):
        if relaunch_as_admin():
            self.app.destroy()

    def _refresh_sched_lbl(self):
        active = get_scheduled_task_status()
        self.sched_lbl.configure(
            text="Tâche planifiée 'PCMopping_AutoClean' active (hebdomadaire)." if active else "Aucune tâche planifiée configurée.",
            text_color=COLORS["text_primary"] if active else COLORS["text_secondary"],
        )

    def _set_sched(self, enable: bool):
        if enable and self.app.managed_policy.disable_auto_clean:
            messagebox.showwarning(
                "Action restreinte",
                "Le nettoyage automatique est désactivé sur ce poste.",
            )
            return
        ok, msg = create_scheduled_task() if enable else delete_scheduled_task()
        self._refresh_sched_lbl()
        if not ok:
            messagebox.showwarning("Planification", msg)
        else:
            messagebox.showinfo("Planification mise à jour", msg or "Opération réussie.")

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
        try:
            cfg.quarantine_retention_days = max(1, min(365, int(self.quarantine_retention_var.get())))
        except ValueError:
            pass
        try:
            cfg.audit_retention_days = max(1, min(365, int(self.audit_retention_var.get())))
        except ValueError:
            pass
        cfg.detect_duplicates = self.dup_var.get()
        cfg.detect_empty_dirs = self.empty_dir_var.get()
        cfg.detect_app_remnants = self.remnants_var.get()
        cfg.use_trash = self.trash_var.get()
        cfg.auto_backup_registry = self.reg_backup_var.get()
        for cid, var in self.cat_vars.items():
            if cid not in self.app.managed_policy.disabled_categories:
                cfg.enabled_categories[cid] = var.get()
        cfg.save()

    def _bulk_cats(self, state: bool):
        for cid, var in self.cat_vars.items():
            if cid not in self.app.managed_policy.disabled_categories:
                var.set(state)
        self._save_settings()

    def _safe_cats_only(self):
        for cid, var in self.cat_vars.items():
            if cid not in self.app.managed_policy.disabled_categories:
                var.set(CATEGORY_MAP[cid].risk == "low")
        self._save_settings()

    def _render_exclusions(self):
        for w in self.excl_container.winfo_children():
            w.destroy()
        paths = self.app.config_data.excluded_paths
        if not paths:
            ctk.CTkLabel(self.excl_container, text="Aucune exclusion personnalisée.", font=FONTS["small"], text_color=COLORS["text_muted"]).pack(anchor="w", pady=4)
            return
        for p in paths:
            row = ctk.CTkFrame(self.excl_container, **card_kwargs(8))
            row.pack(fill="x", pady=2)
            inner = ctk.CTkFrame(row, fg_color="transparent")
            inner.pack(fill="x", padx=12, pady=6)
            ctk.CTkButton(inner, text="Retirer", width=76, height=26, font=FONTS["tiny"], corner_radius=6, **secondary_btn_kwargs(), command=lambda path=p: self._remove_excl(path)).pack(side="right", padx=(8, 0))
            ctk.CTkLabel(inner, text=p, font=FONTS["small"], text_color=COLORS["text_secondary"], anchor="w").pack(side="left", fill="x", expand=True)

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
# ║  5. HISTORIQUE DES OPÉRATIONS                                ║
# ╚══════════════════════════════════════════════════════════════╝


class HistoryPage(ctk.CTkFrame):

    def __init__(self, parent, app: Any):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._build()

    def _build(self):
        scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["scrollbar"],
            scrollbar_button_hover_color=COLORS["text_muted"],
        )
        scroll.pack(fill="both", expand=True, padx=28, pady=18)

        hdr = ctk.CTkFrame(scroll, fg_color="transparent")
        hdr.pack(fill="x", pady=(4, 12))
        ctk.CTkLabel(hdr, text="Historique des opérations", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(side="left")

        history = self.app.config_data.history
        if history:
            ctk.CTkButton(hdr, text="Vider l'historique", width=140, height=30, font=FONTS["tiny"], corner_radius=6, **secondary_btn_kwargs(), command=self._clear_history).pack(side="right")

        total_freed = sum(h.get("freed_bytes", 0) for h in history)
        total_files = sum(h.get("deleted_count", 0) for h in history)
        ctk.CTkLabel(
            scroll,
            text=f"Total cumulé : {total_files:,} éléments traités  •  {human_size(total_freed)} libérés".replace(",", " "),
            font=FONTS["body"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(0, 14))

        if not history:
            ctk.CTkLabel(scroll, text="Aucune opération enregistrée pour l'instant.", font=FONTS["body"], text_color=COLORS["text_muted"]).pack(anchor="w", pady=20)

        self._history_box = ctk.CTkFrame(scroll, fg_color="transparent")
        self._history_box.pack(fill="x")
        self._history_shown = 0
        self._history_more_btn = ctk.CTkButton(
            scroll,
            text="Afficher plus",
            height=30,
            font=FONTS["tiny"],
            corner_radius=6,
            **secondary_btn_kwargs(),
            command=self._render_more_history,
        )
        self._render_more_history()

        self._build_audit_card(scroll)

    def _render_more_history(self) -> None:
        """Affiche l'historique par tranches (150 cartes CTk d'un coup figent la page)."""
        history = self.app.config_data.history
        start = self._history_shown
        end = min(len(history), start + 30)
        for entry in history[start:end]:
            row = ctk.CTkFrame(self._history_box, **card_kwargs(10))
            row.pack(fill="x", pady=4)
            inner = ctk.CTkFrame(row, fg_color="transparent")
            inner.pack(fill="x", padx=16, pady=10)
            err = entry.get("error_count", 0)
            err_txt = f"  ({err} err.)" if err else ""
            ctk.CTkLabel(
                inner,
                text=f"{entry.get('deleted_count', 0):,} élém.  •  {human_size(entry.get('freed_bytes', 0))}{err_txt}".replace(",", " "),
                font=FONTS["body_bold"],
                text_color=COLORS["text_primary"],
            ).pack(side="right", padx=(12, 0))

            action = entry.get("action_type") or entry.get("scan_mode", "Nettoyage")
            det = entry.get("detail", "")
            det_txt = f"  •  {truncate_middle(det, 45)}" if det else ""
            ctk.CTkLabel(
                inner,
                text=f"{entry.get('timestamp', '—')}   •   {action}{det_txt}",
                font=FONTS["small_bold"],
                text_color=COLORS["text_primary"],
                anchor="w",
            ).pack(side="left", fill="x", expand=True)
        self._history_shown = end
        if end < len(history):
            self._history_more_btn.configure(text=f"Afficher plus ({len(history) - end} restants)")
            if not self._history_more_btn.winfo_manager():
                self._history_more_btn.pack(after=self._history_box, pady=(6, 0))
        elif self._history_more_btn.winfo_manager():
            self._history_more_btn.pack_forget()

    def _build_audit_card(self, scroll) -> None:
        card = ctk.CTkFrame(scroll, **card_kwargs(10))
        card.pack(fill="x", pady=(18, 8))
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=12)
        header = ctk.CTkFrame(inner, fg_color="transparent")
        header.pack(fill="x")
        ctk.CTkLabel(
            header,
            text="Journal d'audit local",
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
        ).pack(side="left")
        ctk.CTkButton(
            header,
            text="Ouvrir le dossier",
            width=132,
            height=28,
            font=FONTS["tiny"],
            corner_radius=6,
            **secondary_btn_kwargs(),
            command=self._open_audit_folder,
        ).pack(side="right")
        audit_retention = (
            self.app.managed_policy.audit_retention_days
            or self.app.config_data.audit_retention_days
        )
        if self.app.audit_maintenance_error:
            ctk.CTkLabel(
                inner,
                text=f"Erreur de rétention : {self.app.audit_maintenance_error}",
                font=FONTS["small_bold"],
                text_color=COLORS["text_primary"],
                wraplength=820,
            ).pack(anchor="w", pady=(0, 6))
        ctk.CTkLabel(
            inner,
            text=(
                f"Journal JSONL conservé {audit_retention} jours. Il contient les chemins complets des éléments traités "
                "et reste sur cet ordinateur ; aucune donnée n'est transmise."
            ),
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            justify="left",
            wraplength=820,
        ).pack(anchor="w", pady=(6, 8))
        self.audit_text = ctk.CTkTextbox(
            inner,
            height=190,
            fg_color=COLORS["bg_input"],
            text_color=COLORS["text_secondary"],
            border_width=1,
            border_color=COLORS["border"],
            font=FONTS["tiny"],
        )
        self.audit_text.pack(fill="x")
        self._refresh_audit()

    def _refresh_audit(self) -> None:
        self.audit_text.configure(state="normal")
        self.audit_text.delete("1.0", "end")
        self.audit_text.insert("1.0", "Lecture du journal d'audit…")
        self.audit_text.configure(state="disabled")
        _run_async(self.app, self._read_audit_text, self._show_audit_text)

    @staticmethod
    def _read_audit_text() -> str:
        try:
            events = read_recent_audit_events(limit=100)
        except AuditLogError as exc:
            return f"Impossible de lire le journal d'audit : {exc}"
        lines = [
            f"{event.get('timestamp_utc', '—')}  |  {event.get('result', '—')}  |  "
            f"{event.get('action', '—')}  |  {_audit_display_path(event.get('target_path'))}"
            for event in events
        ]
        return "\n".join(lines) if lines else "Aucun événement d'audit pour le moment."

    def _show_audit_text(self, content) -> None:
        if not self.winfo_exists() or not self.audit_text.winfo_exists():
            return
        if isinstance(content, Exception):
            content = f"Impossible de lire le journal d'audit : {content}"
        self.audit_text.configure(state="normal")
        self.audit_text.delete("1.0", "end")
        self.audit_text.insert("1.0", content)
        self.audit_text.configure(state="disabled")

    def _open_audit_folder(self) -> None:
        try:
            open_in_explorer(audit_directory())
        except (AuditLogError, OSError) as exc:
            messagebox.showerror("Journal d'audit", str(exc))

    def _clear_history(self):
        self.app.config_data.history = []
        self.app.config_data.save()
        self.app.show_page("history")


class QuarantinePage(ctk.CTkFrame):
    """Review, restore, or explicitly purge locally quarantined items."""

    def __init__(self, parent, app: Any):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._build()

    def _build(self) -> None:
        scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["scrollbar"],
            scrollbar_button_hover_color=COLORS["text_muted"],
        )
        scroll.pack(fill="both", expand=True, padx=28, pady=18)

        header = ctk.CTkFrame(scroll, fg_color="transparent")
        header.pack(fill="x", pady=(4, 8))
        ctk.CTkLabel(
            header,
            text="Quarantaine PCMopping",
            font=FONTS["heading"],
            text_color=COLORS["text_primary"],
        ).pack(side="left")
        ctk.CTkButton(
            header,
            text="Actualiser",
            width=100,
            height=30,
            font=FONTS["tiny"],
            corner_radius=6,
            **secondary_btn_kwargs(),
            command=self._refresh,
        ).pack(side="right")
        ctk.CTkLabel(
            scroll,
            text=(
                "Les éléments sont déplacés sur le même volume, sans copie de leur contenu. "
                "La restauration remet le fichier à son chemin d'origine et refuse tout écrasement."
            ),
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            justify="left",
            wraplength=850,
        ).pack(anchor="w", pady=(0, 10))
        self.status_label = ctk.CTkLabel(
            scroll,
            text="",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            justify="left",
            wraplength=850,
        )
        self.status_label.pack(anchor="w", pady=(0, 8))
        self.items_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self.items_frame.pack(fill="both", expand=True)
        self._refresh()

    def _refresh(self) -> None:
        for child in self.items_frame.winfo_children():
            child.destroy()
        self.status_label.configure(text="Lecture de la quarantaine…", text_color=COLORS["text_muted"])
        _run_async(self.app, list_quarantined_items, self._on_items_loaded)

    def _on_items_loaded(self, items) -> None:
        if not self.winfo_exists():
            return
        for child in self.items_frame.winfo_children():  # deux actualisations rapprochées
            child.destroy()
        if isinstance(items, Exception):
            self.status_label.configure(
                text=f"Impossible de lire la quarantaine : {items}",
                text_color=COLORS["text_primary"],
            )
            return

        notices = []
        if self.app.quarantine_expired_count:
            notices.append(f"{self.app.quarantine_expired_count} élément(s) supprimé(s) automatiquement après expiration.")
        if self.app.quarantine_maintenance_errors:
            notices.append(
                f"Échec(s) de rétention : {'; '.join(self.app.quarantine_maintenance_errors[:3])}"
            )
        if self.app.audit_maintenance_error:
            notices.append(f"Journal d'audit : {self.app.audit_maintenance_error}")
        if self.app.policy_error:
            notices.append(f"Politique machine invalide, règles de sécurité renforcées : {self.app.policy_error}")
        status = f"{len(items)} élément(s) en quarantaine"
        if notices:
            status += "\n" + "\n".join(notices)
        self.status_label.configure(text=status, text_color=COLORS["text_secondary"])

        if not items:
            ctk.CTkLabel(
                self.items_frame,
                text="La quarantaine est vide.",
                font=FONTS["body"],
                text_color=COLORS["text_muted"],
            ).pack(anchor="w", pady=20)
            return

        self._items = items
        self._shown_count = 0
        self._more_btn = ctk.CTkButton(
            self.items_frame,
            text="Afficher plus",
            height=30,
            font=FONTS["tiny"],
            corner_radius=6,
            **secondary_btn_kwargs(),
            command=self._render_more,
        )
        self._render_more()

    def _render_more(self) -> None:
        """Affiche les éléments par tranches de 50 : des milliers de cartes figeraient l'interface."""
        purge_disabled = (
            self.app.managed_policy.disable_permanent_delete
            or self.app.managed_policy.require_quarantine
        )
        start = self._shown_count
        end = min(len(self._items), start + _PAGE_CHUNK)
        if self._more_btn.winfo_manager():
            self._more_btn.pack_forget()
        for item in self._items[start:end]:
            card = ctk.CTkFrame(self.items_frame, **card_kwargs(10))
            card.pack(fill="x", pady=4)
            content = ctk.CTkFrame(card, fg_color="transparent")
            content.pack(fill="x", padx=14, pady=10)
            action_row = ctk.CTkFrame(content, fg_color="transparent")
            action_row.pack(side="right", padx=(12, 0))
            ctk.CTkButton(
                action_row,
                text="Restaurer",
                width=90,
                height=28,
                font=FONTS["tiny"],
                corner_radius=6,
                **primary_btn_kwargs(),
                command=lambda item_id=item.item_id: self._restore(item_id),
            ).pack(side="left", padx=3)
            ctk.CTkButton(
                action_row,
                text="Supprimer",
                width=90,
                height=28,
                font=FONTS["tiny"],
                corner_radius=6,
                state="disabled" if purge_disabled else "normal",
                **secondary_btn_kwargs(),
                command=lambda item_id=item.item_id: self._purge(item_id),
            ).pack(side="left", padx=3)
            text_col = ctk.CTkFrame(content, fg_color="transparent")
            text_col.pack(side="left", fill="both", expand=True)
            ctk.CTkLabel(
                text_col,
                text=f"{item.filename}  •  {item.category_id}  •  {human_size(item.size)}  •  risque {item.risk}",
                font=FONTS["small_bold"],
                text_color=COLORS["text_primary"],
                anchor="w",
            ).pack(anchor="w", fill="x")
            ctk.CTkLabel(
                text_col,
                text=f"Origine : {item.original_path}\nMis en quarantaine : {item.quarantined_at}  •  Expire : {item.expires_at}",
                font=FONTS["tiny"],
                text_color=COLORS["text_muted"],
                anchor="w",
                justify="left",
                wraplength=620,
            ).pack(anchor="w", fill="x", pady=(4, 0))
        self._shown_count = end
        if end < len(self._items):
            self._more_btn.configure(text=f"Afficher plus ({len(self._items) - end} restants)")
            self._more_btn.pack(pady=(6, 0))

    def _restore(self, item_id: str) -> None:
        try:
            destination = restore_quarantined_item(item_id)
        except AuditRecordAfterOperationError as exc:
            messagebox.showwarning(
                "Restauré, journal incomplet",
                f"L'élément a été restauré, mais le résultat n'a pas pu être journalisé :\n{exc}",
            )
            self._refresh()
            return
        except (AuditLogError, QuarantineError, OSError) as exc:
            messagebox.showerror("Restauration impossible", str(exc))
            return
        messagebox.showinfo("Élément restauré", f"L'élément a été restauré ici :\n{destination}")
        self._refresh()

    def _purge(self, item_id: str) -> None:
        try:
            self.app.managed_policy.check_deletion_mode("permanent")
        except PolicyConfigurationError as exc:
            messagebox.showwarning("Action restreinte", str(exc))
            return
        if not messagebox.askyesno(
            "Suppression définitive",
            "Supprimer définitivement cet élément de la quarantaine ? Cette action est irréversible.",
        ):
            return
        try:
            purge_quarantined_item(item_id, policy=self.app.managed_policy)
        except AuditRecordAfterOperationError as exc:
            messagebox.showwarning(
                "Supprimé, journal incomplet",
                f"L'élément a été supprimé, mais le résultat n'a pas pu être journalisé :\n{exc}",
            )
            self._refresh()
            return
        except (AuditLogError, QuarantineError, OSError) as exc:
            messagebox.showerror("Suppression impossible", str(exc))
            return
        self._refresh()
