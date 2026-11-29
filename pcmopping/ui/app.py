"""
PCMopping - Application principale (interface minimaliste monochrome Noir / Blanc / Gris)
"""

import csv
import json
import os
import platform
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional

try:
    import customtkinter as ctk
except ImportError:
    messagebox.showerror(
        "Dépendance manquante",
        "customtkinter n'est pas installé.\n\nExécutez :\n  python -m pip install customtkinter",
    )
    sys.exit(1)

from pcmopping.core import system_tools
from pcmopping.core.ai_advisor import FileAdvice, advise_file
from pcmopping.core.audit import (
    AuditLogError,
    AuditRecordAfterOperationError,
    audited_operation,
    prune_audit_logs,
)
from pcmopping.core.cleanup import clean_detected_item, protect_last_copies
from pcmopping.core.config import DEFAULT_ENABLED_CATEGORIES, AppConfig
from pcmopping.core.enterprise_policy import ManagedPolicy, PolicyConfigurationError, load_managed_policy
from pcmopping.core.quarantine import QuarantineError, expire_quarantined_items
from pcmopping.core.scanner import (
    CATEGORIES,
    DetectedFile,
    Scanner,
    empty_recycle_bin,
    get_local_drives,
    get_recycle_bin_info,
    human_size,
)
from pcmopping.core.system_tools import is_admin, open_in_explorer, relaunch_as_admin
from pcmopping.ui.theme import (
    COLORS,
    FONTS,
    attach_tree_scrollbars,
    bind_entry_with_var,
    card_kwargs,
    get_theme_mode,
    load_ui_theme,
    optionmenu_kwargs,
    primary_btn_kwargs,
    radio_kwargs,
    save_ui_theme,
    secondary_btn_kwargs,
    set_theme_mode,
    truncate_middle,
)
from pcmopping.ui.tools_pages import (
    DiskAnalyzerPage,
    HistoryPage,
    QuarantinePage,
    RegistryPage,
    SettingsPage,
    ToolsPage,
)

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


_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralise l'injection de formules tableur (CWE-1236) lors de l'export CSV."""
    if isinstance(value, str) and value and value[0] in _CSV_FORMULA_PREFIXES:
        return "'" + value
    return value


def _background_runner(results: "queue.SimpleQueue", job_id: int, work) -> None:
    try:
        result = work()
    except Exception as exc:  # le callback décide quoi afficher
        result = exc
    work = None  # ne garder aucune référence à l'appelant dans ce thread
    results.put((job_id, result))


def _init_com_for_thread() -> None:
    """Initialise COM (STA) pour un thread de travail qui appelle des API Shell (Corbeille)."""
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.ole32.CoInitializeEx(None, 2)
        except Exception:
            pass


def resource_path(rel_path: str) -> str:
    base = getattr(
        sys,
        "_MEIPASS",
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    )
    return os.path.join(base, rel_path)


# ╔══════════════════════════════════════════════════════════════╗
# ║  FENÊTRE PRINCIPALE                                          ║
# ╚══════════════════════════════════════════════════════════════╝


class PCMoppingApp(ctk.CTk):
    """Fenêtre principale minimaliste de PCMopping."""

    def __init__(self):
        super().__init__()

        self.title("PCMopping — Maintenance & Audit Système Windows")

        try:
            self.dpi_scale = max(1.0, float(self._get_window_scaling()))
        except Exception:
            self.dpi_scale = 1.0

        set_theme_mode(load_ui_theme(), self.dpi_scale)
        self.configure(fg_color=COLORS["bg_dark"])

        sw_log = max(800, int(self.winfo_screenwidth() / self.dpi_scale))
        sh_log = max(600, int(self.winfo_screenheight() / self.dpi_scale))
        init_w = min(1360, max(1060, sw_log - 48))
        init_h = min(850, max(640, sh_log - 74))
        min_w = min(1100, init_w)
        min_h = min(700, init_h)
        pos_x = max(10, (sw_log - init_w) // 2)
        pos_y = max(8, (sh_log - init_h - 32) // 2)

        self.geometry(f"{init_w}x{init_h}+{pos_x}+{pos_y}")
        self.minsize(min_w, min_h)

        ico = resource_path(os.path.join("assets", "icon.ico"))
        if os.path.exists(ico):
            try:
                self.iconbitmap(ico)
            except Exception:
                pass

        self.config_data = AppConfig.load()
        self.policy_error: str | None = None
        try:
            self.managed_policy = load_managed_policy(set(DEFAULT_ENABLED_CATEGORIES))
        except PolicyConfigurationError as exc:
            self.managed_policy = ManagedPolicy.fail_closed()
            self.policy_error = str(exc)
        self.config_data.set_managed_policy(self.managed_policy)
        self.audit_maintenance_error: str | None = None
        self.quarantine_expired_count = 0
        self.quarantine_maintenance_errors: List[str] = []
        self._bg_results: "queue.SimpleQueue" = queue.SimpleQueue()
        self._bg_callbacks: Dict[int, Any] = {}
        self._bg_seq = 0
        self._bg_pending = 0
        self._bg_poll_scheduled = False
        self._sidebar_job_running = False
        self._sidebar_last_data: Optional[tuple] = None
        self._sidebar_drive_rows: List[tuple] = []
        # Rétention audit / quarantaine : lecture de centaines de manifestes possible, donc
        # exécutée en arrière-plan pour que la fenêtre s'ouvre immédiatement.
        self.run_in_background(self._startup_maintenance, self._on_startup_maintenance_done)
        self.scanner = Scanner()
        self.pending_scan_request: Optional[tuple] = None
        self.current_page_name: str = "home"
        self._content_frame: Optional[ctk.CTkFrame] = None

        self._build_sidebar()
        self._build_content()
        self.show_page("home")

    # ── Tâches d'arrière-plan (jamais de travail bloquant sur le thread Tk) ──

    def run_in_background(self, work, on_done=None) -> None:
        """Exécute work() dans un thread puis on_done(résultat) sur le thread de l'interface.

        Le callback (souvent une méthode de page, donc lié à des widgets et variables Tk) reste
        référencé uniquement côté thread principal : une page détruite ne doit jamais être
        libérée depuis un thread de travail (« main thread is not in main loop »).
        """
        self._bg_seq += 1
        job_id = self._bg_seq
        self._bg_callbacks[job_id] = on_done
        self._bg_pending += 1
        threading.Thread(target=_background_runner, args=(self._bg_results, job_id, work), daemon=True).start()
        self._schedule_bg_poll()

    def _schedule_bg_poll(self) -> None:
        if not self._bg_poll_scheduled:
            self._bg_poll_scheduled = True
            try:
                self.after(40, self._poll_bg_results)
            except Exception:
                self._bg_poll_scheduled = False

    def _poll_bg_results(self) -> None:
        self._bg_poll_scheduled = False
        while True:
            try:
                job_id, result = self._bg_results.get_nowait()
            except queue.Empty:
                break
            self._bg_pending = max(0, self._bg_pending - 1)
            callback = self._bg_callbacks.pop(job_id, None)
            if callback is not None:
                try:
                    callback(result)
                except Exception:
                    pass
        if self._bg_pending > 0:
            self._schedule_bg_poll()

    def _startup_maintenance(self) -> tuple:
        audit_error = None
        try:
            prune_audit_logs(self.managed_policy.audit_retention_days or self.config_data.audit_retention_days)
        except AuditLogError as exc:
            audit_error = str(exc)
        retention_days = self.managed_policy.quarantine_retention_days or self.config_data.quarantine_retention_days
        expired, errors = 0, []
        try:
            expired, errors = expire_quarantined_items(retention_days, policy=self.managed_policy)
        except (AuditLogError, PolicyConfigurationError, QuarantineError, OSError, ValueError) as exc:
            errors = [str(exc)]
        return audit_error, expired, list(errors)

    def _on_startup_maintenance_done(self, result) -> None:
        if isinstance(result, Exception):
            self.quarantine_maintenance_errors.append(str(result))
            return
        self.audit_maintenance_error, self.quarantine_expired_count, self.quarantine_maintenance_errors = result

    def px(self, logical_px: int) -> int:
        """Convertit une largeur logique en pixels physiques pour ttk.Treeview."""
        return max(24, round(logical_px * self.dpi_scale))

    def set_ui_theme(self, mode: str) -> None:
        """Bascule le thème monochrome (dark/light) et rafraîchit toute l'interface."""
        clean = set_theme_mode(mode, self.dpi_scale)
        save_ui_theme(clean)
        self.configure(fg_color=COLORS["bg_dark"])
        if hasattr(self, "sidebar_wrap") and self.sidebar_wrap.winfo_exists():
            self.sidebar_wrap.destroy()
        self._build_sidebar()
        if hasattr(self, "content") and self.content.winfo_exists():
            self.content.configure(fg_color=COLORS["bg_dark"])
        self.show_page(self.current_page_name)

    # ── Sidebar ──────────────────────────────────────────────

    def _build_sidebar(self):
        self.sidebar_wrap = ctk.CTkFrame(self, width=246, corner_radius=0, fg_color=COLORS["bg_sidebar"])
        pack_kw = {"side": "left", "fill": "y"}
        if self._content_frame is not None and self._content_frame.winfo_exists():
            pack_kw["before"] = self._content_frame
        self.sidebar_wrap.pack(**pack_kw)
        self.sidebar_wrap.pack_propagate(False)

        # Filet vertical 1px à droite de la sidebar
        ctk.CTkFrame(self.sidebar_wrap, width=1, corner_radius=0, fg_color=COLORS["border"]).pack(side="right", fill="y")

        self.sidebar = ctk.CTkFrame(self.sidebar_wrap, corner_radius=0, fg_color="transparent")
        self.sidebar.pack(side="left", fill="both", expand=True)

        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=18, pady=(16, 6))

        title_row = ctk.CTkFrame(brand, fg_color="transparent")
        title_row.pack(fill="x")
        ctk.CTkLabel(title_row, text="///", font=("Consolas", 18, "bold"), text_color=COLORS["text_muted"]).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(title_row, text="PCMopping", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(side="left")
        is_dark = get_theme_mode() == "dark"
        self.theme_toggle_btn = ctk.CTkButton(
            title_row,
            text="Jour" if is_dark else "Nuit",
            width=58,
            height=24,
            font=FONTS["tiny"],
            corner_radius=6,
            **secondary_btn_kwargs(),
            command=lambda m=("light" if is_dark else "dark"): self.set_ui_theme(m),
        )
        self.theme_toggle_btn.pack(side="right", pady=2)

        adm = is_admin()
        ctk.CTkLabel(
            brand,
            text="SESSION ADMINISTRATEUR" if adm else "SESSION STANDARD",
            font=("Segoe UI", 9, "bold"),
            text_color=COLORS["text_primary"] if adm else COLORS["text_muted"],
            anchor="w",
        ).pack(anchor="w", pady=(6, 0))
        if not adm:
            ctk.CTkButton(
                brand,
                text="Relancer en Admin",
                height=26,
                width=140,
                font=FONTS["tiny"],
                corner_radius=6,
                **secondary_btn_kwargs(),
                command=self._elevate,
            ).pack(anchor="w", pady=(8, 0))

        ctk.CTkFrame(self.sidebar, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=18, pady=10)

        self.nav_buttons: Dict[str, ctk.CTkButton] = {}
        nav_items = [
            ("home", "Tableau de bord"),
            ("scan", "Analyser le poste"),
            ("results", "Fichiers détectés"),
            ("disk", "Analyseur Disque"),
            ("registry", "Registre Windows"),
            ("tools", "Outils Système"),
            ("quarantine", "Quarantaine"),
            ("settings", "Paramètres"),
            ("history", "Historique"),
        ]
        for key, text in nav_items:
            btn = ctk.CTkButton(
                self.sidebar,
                text=f"  {text}",
                font=FONTS["small_bold"],
                fg_color="transparent",
                text_color=COLORS["text_secondary"],
                hover_color=COLORS["bg_card_hover"],
                border_width=0,
                border_color=COLORS["border_strong"],
                anchor="w",
                height=38,
                corner_radius=8,
                command=lambda k=key: self.show_page(k),
            )
            btn.pack(fill="x", padx=14, pady=2)
            self.nav_buttons[key] = btn

        self.sidebar_bottom = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        self.sidebar_bottom.pack(side="bottom", fill="x", padx=14, pady=(4, 16))
        self._build_sidebar_status()
        self.refresh_sidebar_status()

    def _elevate(self):
        if relaunch_as_admin():
            self.destroy()

    def _build_sidebar_status(self) -> None:
        """Crée une seule fois les widgets du bas de la barre latérale (remplis ensuite à chaud)."""
        rb_box = ctk.CTkFrame(self.sidebar_bottom, **card_kwargs(8))
        rb_box.pack(fill="x", pady=(0, 10))
        rb_inner = ctk.CTkFrame(rb_box, fg_color="transparent")
        rb_inner.pack(fill="x", padx=10, pady=8)
        self.rb_empty_btn = ctk.CTkButton(
            rb_inner,
            text="Vider",
            width=48,
            height=22,
            font=FONTS["tiny"],
            corner_radius=5,
            **primary_btn_kwargs(),
            command=self._empty_recycle_bin_action,
        )
        self.rb_label = ctk.CTkLabel(
            rb_inner,
            text="Corbeille : …",
            font=FONTS["tiny"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.rb_label.pack(side="left", fill="x", expand=True)
        self.drives_box = ctk.CTkFrame(self.sidebar_bottom, fg_color="transparent")
        self.drives_box.pack(fill="x")
        self._sidebar_drive_rows = []
        if self._sidebar_last_data is not None:
            self._apply_sidebar_data(self._sidebar_last_data)

    @staticmethod
    def _collect_sidebar_data() -> tuple:
        _init_com_for_thread()
        rb_size, rb_count = get_recycle_bin_info()
        drives = []
        if HAS_PSUTIL:
            for drv in get_local_drives()[:3]:
                try:
                    disk = psutil.disk_usage(drv)
                    drives.append((drv, disk.free, disk.percent))
                except Exception:
                    pass
        return rb_size, rb_count, drives

    def _apply_sidebar_data(self, data) -> None:
        self._sidebar_job_running = False
        if isinstance(data, Exception) or not hasattr(self, "rb_label") or not self.rb_label.winfo_exists():
            return
        self._sidebar_last_data = data
        rb_size, rb_count, drives = data
        self.rb_label.configure(text=f"Corbeille : {human_size(rb_size)} ({rb_count})")
        if rb_count > 0 or rb_size > 0:
            if not self.rb_empty_btn.winfo_manager():
                self.rb_empty_btn.pack(side="right", padx=(4, 0), before=self.rb_label)
        elif self.rb_empty_btn.winfo_manager():
            self.rb_empty_btn.pack_forget()

        if len(self._sidebar_drive_rows) != len(drives):
            for w in self.drives_box.winfo_children():
                w.destroy()
            self._sidebar_drive_rows = []
            for _ in drives:
                lbl = ctk.CTkLabel(self.drives_box, text="", font=FONTS["tiny"], text_color=COLORS["text_muted"])
                lbl.pack(anchor="w", pady=(3, 2))
                bar = ctk.CTkProgressBar(self.drives_box, fg_color=COLORS["border"], height=4, corner_radius=2)
                bar.pack(fill="x", pady=(0, 4))
                self._sidebar_drive_rows.append((lbl, bar))
        for (lbl, bar), (drv, free, pct) in zip(self._sidebar_drive_rows, drives):
            lbl.configure(text=f"{drv}   {human_size(free)} libre ({100 - pct:.0f}%)")
            bar.configure(progress_color=COLORS["primary"] if pct >= 85 else COLORS["text_secondary"])
            bar.set(pct / 100.0)

    def refresh_sidebar_status(self):
        if "results" in self.nav_buttons:
            cnt = len(self.scanner.results)
            lbl = f"  Fichiers ({cnt:,})".replace(",", " ") if cnt else "  Fichiers détectés"
            self.nav_buttons["results"].configure(text=lbl)
        # Corbeille + disques : SHQueryRecycleBin et disk_usage peuvent prendre plusieurs
        # secondes (corbeille pleine, disque en veille) -> jamais sur le thread de l'interface.
        if not self._sidebar_job_running:
            self._sidebar_job_running = True
            self.run_in_background(self._collect_sidebar_data, self._apply_sidebar_data)

    def _empty_recycle_bin_action(self):
        try:
            self.managed_policy.check_deletion_mode("permanent")
        except PolicyConfigurationError as exc:
            messagebox.showwarning("Action restreinte", str(exc))
            return
        if not messagebox.askyesno("Vider la Corbeille", "Vider définitivement la Corbeille Windows ?"):
            return
        rb_sz, rb_cnt = get_recycle_bin_info()
        try:
            emptied = audited_operation(
                "empty_recycle_bin",
                "Windows Recycle Bin",
                empty_recycle_bin,
                size_bytes=rb_sz,
                details=f"{rb_cnt} élément(s)",
            )
        except AuditRecordAfterOperationError as exc:
            self.config_data.add_history_entry("Corbeille Windows", rb_cnt, rb_sz, 1, "Vidage effectué, audit incomplet")
            self.refresh_sidebar_status()
            messagebox.showwarning("Vidage effectué, audit incomplet", str(exc))
            return
        except (AuditLogError, OSError, RuntimeError) as exc:
            messagebox.showerror("Vidage de la Corbeille", str(exc))
            return
        if emptied:
            self.config_data.add_history_entry("Corbeille Windows", rb_cnt, rb_sz, 0, "Vidage complet")
        self.refresh_sidebar_status()

    # ── Navigation ───────────────────────────────────────────

    def _build_content(self):
        self.content = ctk.CTkFrame(self, fg_color=COLORS["bg_dark"], corner_radius=0)
        self._content_frame = self.content
        self.content.pack(side="right", fill="both", expand=True)

    def _clear_content(self):
        for w in self.content.winfo_children():
            w.destroy()

    def _set_active_nav(self, key: str):
        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(
                    fg_color=COLORS["bg_card"],
                    border_width=1,
                    border_color=COLORS["border_strong"],
                    text_color=COLORS["text_primary"],
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    border_width=0,
                    text_color=COLORS["text_secondary"],
                )

    def show_page(self, name: str):
        self.current_page_name = name
        self._clear_content()
        self._set_active_nav(name)
        self.refresh_sidebar_status()
        page_map = {
            "home": HomePage,
            "scan": ScanPage,
            "results": ResultsPage,
            "disk": DiskAnalyzerPage,
            "registry": RegistryPage,
            "tools": ToolsPage,
            "quarantine": QuarantinePage,
            "settings": SettingsPage,
            "history": HistoryPage,
        }
        page_cls = page_map.get(name, HomePage)
        page_cls(self.content, self).pack(fill="both", expand=True)

    def launch_scan_mode(self, mode: str, custom_paths: Optional[List[str]] = None):
        self.pending_scan_request = (mode, custom_paths or [])
        self.show_page("scan")


# ╔══════════════════════════════════════════════════════════════╗
# ║  PAGE ACCUEIL / TABLEAU DE BORD                              ║
# ╚══════════════════════════════════════════════════════════════╝


class HomePage(ctk.CTkFrame):

    _SPECS_CACHE: Optional[Dict[str, str]] = None

    def __init__(self, parent, app: PCMoppingApp):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self._mode_desc_labels: List[ctk.CTkLabel] = []
        self._kpi_labels: Dict[str, tuple] = {}
        self._last_grid_width = 0
        self._resize_job: Optional[str] = None
        self._build()
        self.app.run_in_background(self._collect_kpis, self._apply_kpis)

    def destroy(self):
        if self._resize_job is not None:
            try:
                self.after_cancel(self._resize_job)
            except Exception:
                pass
            self._resize_job = None
        super().destroy()

    @classmethod
    def _cached_specs(cls) -> Dict[str, str]:
        # Le matériel ne change pas pendant la session : lecture unique du Registre
        if cls._SPECS_CACHE is None:
            cls._SPECS_CACHE = cls._collect_specs()
        return cls._SPECS_CACHE

    @staticmethod
    def _collect_kpis() -> Dict[str, tuple]:
        total_free = 0
        ram_txt = "N/A"
        cpu_txt = "N/A"
        if HAS_PSUTIL:
            for drv in get_local_drives():
                try:
                    total_free += psutil.disk_usage(drv).free
                except Exception:
                    pass
            try:
                vm = psutil.virtual_memory()
                ram_txt = f"RAM {vm.percent:.0f}% ({human_size(vm.available)} libre)"
                cpu_txt = f"{psutil.cpu_percent(interval=0.2):.0f} %"
            except Exception:
                pass
        _init_com_for_thread()
        rb_sz, rb_cnt = get_recycle_bin_info()
        return {
            "disks": (human_size(total_free) if total_free else "N/A", "Espace libre cumulé"),
            "load": (f"CPU {cpu_txt}", ram_txt),
            "bin": (human_size(rb_sz), f"{rb_cnt} élément(s)"),
        }

    def _apply_kpis(self, data) -> None:
        if isinstance(data, Exception) or not self.winfo_exists():
            return
        for key, (val, sub) in data.items():
            labels = self._kpi_labels.get(key)
            if labels and labels[0].winfo_exists():
                labels[0].configure(text=val)
                labels[1].configure(text=sub)

    @staticmethod
    def _collect_specs() -> Dict[str, str]:
        fn = getattr(system_tools, "get_system_specs", None)
        if callable(fn):
            try:
                sp = fn()
                if isinstance(sp, dict):
                    os_line = sp.get("os_name") or f"{platform.system()} {platform.release()}"
                    if sp.get("os_build"):
                        os_line += f"  (Build {sp['os_build']})"
                    cpu_line = sp.get("cpu_model") or platform.processor() or "Processeur"
                    cores = sp.get("cpu_cores_logical")
                    if cores:
                        cpu_line += f"  •  {sp.get('cpu_cores_physical') or cores}C/{cores}T"
                    gpu_line = sp.get("gpu_name") or sp.get("motherboard") or sp.get("system_model") or platform.machine()
                    host = sp.get("machine_name") or platform.node()
                    up = sp.get("uptime_str") or "—"
                    ram_gb = sp.get("ram_total_gb")
                    ram_str = f"{ram_gb:.1f} Go" if ram_gb else (human_size(sp["ram_total_bytes"]) if sp.get("ram_total_bytes") else "—")
                    return {
                        "os": os_line,
                        "cpu": cpu_line,
                        "hw": f"{host}  •  {gpu_line}",
                        "session": f"RAM {ram_str}  •  Uptime {up}  •  Python {sp.get('python_version', platform.python_version())}",
                    }
            except Exception:
                pass
        return {
            "os": f"{platform.system()} {platform.release()}",
            "cpu": platform.processor() or "Processeur",
            "hw": f"{platform.node()}  •  {platform.machine()}",
            "session": f"Python {platform.python_version()}",
        }

    def _build(self):
        scroll = ctk.CTkScrollableFrame(
            self,
            fg_color="transparent",
            scrollbar_button_color=COLORS["scrollbar"],
            scrollbar_button_hover_color=COLORS["text_muted"],
        )
        scroll.pack(fill="both", expand=True, padx=28, pady=18)

        ctk.CTkLabel(scroll, text="Tableau de bord", font=FONTS["title"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(2, 2))
        subtitle = ctk.CTkLabel(
            scroll,
            text=f"Maintenance Windows minimaliste, gratuite et ouverte à tous : {len(CATEGORIES)} catégories d'analyse, fichiers fantômes, doublons SHA-256, registre, disque et outils système.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            justify="left",
            wraplength=760,
        )
        subtitle.pack(anchor="w", pady=(0, 12))

        if self.app.policy_error:
            ctk.CTkLabel(
                scroll,
                text=f"Paramètres système restreints : les actions destructives sont bloquées par sécurité. {self.app.policy_error}",
                font=FONTS["small_bold"],
                text_color=COLORS["text_primary"],
                wraplength=800,
                justify="left",
            ).pack(anchor="w", pady=(0, 12))

        # Bandeau matériel / poste de travail (façon CCleaner header)
        specs = self._cached_specs()
        spec_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        spec_card.pack(fill="x", pady=(0, 14))
        sp_grid = ctk.CTkFrame(spec_card, fg_color="transparent")
        sp_grid.pack(fill="x", padx=14, pady=10)
        sp_grid.columnconfigure((0, 1), weight=1, uniform="speccol")

        for idx, (k_lbl, v_txt) in enumerate(
            [
                ("SYSTÈME", specs["os"]),
                ("PROCESSEUR", specs["cpu"]),
                ("POSTE & GRAPHIQUE", specs["hw"]),
                ("MÉMOIRE & SESSION", specs["session"]),
            ]
        ):
            r, c = divmod(idx, 2)
            cell = ctk.CTkFrame(sp_grid, fg_color="transparent")
            cell.grid(row=r, column=c, sticky="ew", padx=6, pady=2)
            ctk.CTkLabel(cell, text=k_lbl, font=("Segoe UI", 9, "bold"), text_color=COLORS["text_muted"], anchor="w").pack(anchor="w")
            ctk.CTkLabel(cell, text=truncate_middle(v_txt, 64), font=FONTS["small"], text_color=COLORS["text_primary"], anchor="w").pack(anchor="w")

        # KPI 4 cartes
        kpi = ctk.CTkFrame(scroll, fg_color="transparent")
        kpi.pack(fill="x", pady=(0, 18))
        kpi.columnconfigure((0, 1, 2, 3), weight=1, uniform="kpicol")

        detected_cnt = len(self.app.scanner.results)
        det_txt = f"{detected_cnt:,} ({human_size(self.app.scanner.total_size)})".replace(",", " ") if detected_cnt else "Aucune"

        for idx, (key, tag, val, sub) in enumerate(
            [
                ("disks", "DISQUES", "…", "Espace libre cumulé"),
                ("load", "CHARGE", "…", "Mesure en cours"),
                ("bin", "CORBEILLE", "…", "Lecture en cours"),
                ("scan", "DERNIÈRE ANALYSE", det_txt, "Éléments détectés"),
            ]
        ):
            card = ctk.CTkFrame(kpi, height=96, **card_kwargs(10))
            card.grid(row=0, column=idx, padx=5, sticky="nsew")
            card.grid_propagate(False)
            inner = ctk.CTkFrame(card, fg_color="transparent")
            inner.pack(fill="both", expand=True, padx=14, pady=12)
            ctk.CTkLabel(inner, text=tag, font=("Segoe UI", 9, "bold"), text_color=COLORS["text_muted"], anchor="w").pack(anchor="w")
            val_lbl = ctk.CTkLabel(inner, text=val, font=FONTS["subheading"], text_color=COLORS["text_primary"], anchor="w")
            val_lbl.pack(anchor="w", pady=(4, 2))
            sub_lbl = ctk.CTkLabel(inner, text=sub, font=FONTS["tiny"], text_color=COLORS["text_secondary"], anchor="w")
            sub_lbl.pack(anchor="w")
            self._kpi_labels[key] = (val_lbl, sub_lbl)

        # Modes d'analyse rapide
        ctk.CTkLabel(scroll, text="Analyses", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(2, 8))

        modes_grid = ctk.CTkFrame(scroll, fg_color="transparent")
        modes_grid.pack(fill="x", pady=(0, 16))
        modes_grid.columnconfigure((0, 1), weight=1, uniform="modecol")

        mode_specs = [
            (
                "Bilan Rapide (Système, Navigateurs & Apps)",
                "Nettoie Temp, caches Edge/Chrome/Firefox/Brave, Store/UWP, Discord/VS Code/Steam, journaux, dumps et raccourcis fantômes.",
                True,
                lambda: self.app.launch_scan_mode("quick"),
            ),
            (
                "Revue Profil Utilisateur Complet",
                "Inspecte votre profil (Bureau, Téléchargements, Documents) : fantômes, inutilisés, doublons SHA-256 et gros fichiers.",
                False,
                lambda: self.app.launch_scan_mode("user_profile"),
            ),
            (
                "Revue Complète du Poste (Tous les disques)",
                "Analyse tous les lecteurs locaux avec protections Windows/clés privées, détection des doublons et fichiers dormants.",
                False,
                lambda: self.app.launch_scan_mode("full"),
            ),
            (
                "Analyser un dossier spécifique…",
                "Ciblez un disque ou répertoire précis pour lister ses fichiers fantômes, inutilisés, temporaires et doublons.",
                False,
                self._pick_custom_folder,
            ),
        ]

        for idx, (title, desc, is_primary, cmd) in enumerate(mode_specs):
            r, c = divmod(idx, 2)
            box = ctk.CTkFrame(modes_grid, **card_kwargs(10))
            box.grid(row=r, column=c, padx=5, pady=5, sticky="nsew")
            inner = ctk.CTkFrame(box, fg_color="transparent")
            inner.pack(fill="both", expand=True, padx=16, pady=14)
            ctk.CTkLabel(inner, text=title, font=FONTS["body_bold"], text_color=COLORS["text_primary"], anchor="w").pack(anchor="w", fill="x")
            d_lbl = ctk.CTkLabel(inner, text=desc, font=FONTS["small"], text_color=COLORS["text_secondary"], wraplength=280, justify="left", anchor="w")
            d_lbl.pack(anchor="w", fill="x", pady=(5, 12))
            self._mode_desc_labels.append(d_lbl)
            btn_kw = primary_btn_kwargs() if is_primary else secondary_btn_kwargs()
            ctk.CTkButton(inner, text="Lancer →", font=FONTS["small_bold"], height=32, width=124, corner_radius=7, **btn_kw, command=cmd).pack(anchor="w")

        def _apply_wrap(width: int):
            self._resize_job = None
            if not self.winfo_exists():
                return
            logical_w = width / max(1.0, self.app.dpi_scale)
            col_wrap = max(210, int(logical_w / 2) - 58)
            full_wrap = max(460, int(logical_w) - 24)
            for lbl in self._mode_desc_labels:
                if lbl.winfo_exists():
                    lbl.configure(wraplength=col_wrap)
            if subtitle.winfo_exists():
                subtitle.configure(wraplength=full_wrap)

        def _on_grid_resize(event):
            # Ignorer les micro-variations et regrouper les événements pendant le redimensionnement
            if abs(event.width - self._last_grid_width) < 12:
                return
            self._last_grid_width = event.width
            if self._resize_job is not None:
                self.after_cancel(self._resize_job)
            self._resize_job = self.after(120, lambda w=event.width: _apply_wrap(w))

        modes_grid.bind("<Configure>", _on_grid_resize)

        # Accès rapides Suite
        ctk.CTkLabel(scroll, text="Suite d'entretien", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(4, 8))
        suite_row = ctk.CTkFrame(scroll, fg_color="transparent")
        suite_row.pack(fill="x", pady=(0, 18))
        suite_row.columnconfigure((0, 1, 2, 3), weight=1, uniform="suitecol")

        for idx, (lbl, page_key) in enumerate(
            [
                ("Analyseur Disque", "disk"),
                ("Nettoyeur Registre", "registry"),
                ("Démarrage & Outils", "tools"),
                ("Paramètres & Seuils", "settings"),
            ]
        ):
            ctk.CTkButton(
                suite_row,
                text=lbl,
                height=40,
                corner_radius=8,
                font=FONTS["small_bold"],
                fg_color=COLORS["bg_card"],
                hover_color=COLORS["bg_card_hover"],
                text_color=COLORS["text_primary"],
                border_width=1,
                border_color=COLORS["border"],
                command=lambda k=page_key: self.app.show_page(k),
            ).grid(row=0, column=idx, padx=5, sticky="nsew")

        # Grille compacte et légère des catégories (3 colonnes dans un seul conteneur)
        cat_hdr = ctk.CTkFrame(scroll, fg_color="transparent")
        cat_hdr.pack(fill="x", pady=(4, 8))
        enabled_cnt = sum(1 for c in CATEGORIES if self.app.config_data.is_category_enabled(c.id))
        ctk.CTkLabel(cat_hdr, text=f"Couverture ({enabled_cnt}/{len(CATEGORIES)} catégories actives)", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(side="left")
        ctk.CTkButton(cat_hdr, text="Configurer →", width=110, height=28, font=FONTS["tiny"], corner_radius=6, **secondary_btn_kwargs(), command=lambda: self.app.show_page("settings")).pack(side="right")

        cat_card = ctk.CTkFrame(scroll, **card_kwargs(10))
        cat_card.pack(fill="x", pady=(0, 6))
        cat_grid = ctk.CTkFrame(cat_card, fg_color="transparent")
        cat_grid.pack(fill="x", padx=14, pady=10)
        cat_grid.columnconfigure((0, 1, 2), weight=1, uniform="catov")

        risk_tag = {"low": "Faible", "medium": "Modéré", "high": "Vérifier"}
        for idx, cat in enumerate(CATEGORIES):
            r, c = divmod(idx, 3)
            enabled = self.app.config_data.is_category_enabled(cat.id)
            prefix = "●" if enabled else "○"
            txt = f"{prefix}  {cat.name}  [{risk_tag.get(cat.risk, cat.risk)}]"
            ctk.CTkLabel(
                cat_grid,
                text=txt,
                font=FONTS["tiny"],
                text_color=COLORS["text_primary"] if enabled else COLORS["text_muted"],
                anchor="w",
            ).grid(row=r, column=c, sticky="w", padx=6, pady=3)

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
        container.pack(fill="both", expand=True, padx=28, pady=20)

        top_card = ctk.CTkFrame(container, **card_kwargs(12))
        top_card.pack(fill="x", pady=(0, 18))
        ti = ctk.CTkFrame(top_card, fg_color="transparent")
        ti.pack(fill="x", padx=20, pady=16)

        ctk.CTkLabel(ti, text="Configuration de l'analyse", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(0, 10))

        mode_row = ctk.CTkFrame(ti, fg_color="transparent")
        mode_row.pack(fill="x", pady=(0, 10))
        for m_val, m_lbl in [
            ("quick", "Rapide (Système & Apps)"),
            ("user_profile", "Profil Utilisateur"),
            ("full", "Poste Complet (Disques)"),
            ("custom", "Dossier choisi"),
        ]:
            ctk.CTkRadioButton(mode_row, text=m_lbl, variable=self.selected_mode, value=m_val, font=FONTS["small_bold"], **radio_kwargs(), command=self._on_mode_change).pack(side="left", padx=(0, 16))

        self.custom_row = ctk.CTkFrame(ti, fg_color="transparent")
        self.custom_entry = ctk.CTkEntry(
            self.custom_row,
            placeholder_text="Sélectionnez un dossier ou un lecteur…",
            placeholder_text_color=COLORS["text_secondary"],
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            height=36,
        )
        self.custom_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        bind_entry_with_var(self.custom_entry, self.custom_folder_var)
        ctk.CTkButton(self.custom_row, text="Parcourir…", width=110, height=36, **secondary_btn_kwargs(), command=self._browse_folder).pack(side="right")

        btn_row = ctk.CTkFrame(ti, fg_color="transparent")
        btn_row.pack(fill="x", pady=(6, 0))
        self.start_btn = ctk.CTkButton(btn_row, text="Lancer l'analyse", font=FONTS["body_bold"], height=40, width=190, corner_radius=8, **primary_btn_kwargs(), command=self._trigger_manual_scan)
        self.start_btn.pack(side="left")

        cfg = self.app.config_data
        self.cfg_summary_lbl = ctk.CTkLabel(
            btn_row,
            text=f"Inutilisés ≥ {cfg.unused_days} j  •  Gros fichiers ≥ {cfg.large_file_mb} Mo  •  Doublons SHA-256 : {'Oui' if cfg.detect_duplicates else 'Non'}",
            font=FONTS["small"],
            text_color=COLORS["text_muted"],
            anchor="w",
            justify="left",
            wraplength=480,
        )
        self.cfg_summary_lbl.pack(side="left", fill="x", expand=True, padx=(16, 0))
        self._btn_row_width = 0

        def _on_btn_row_resize(e):
            if abs(e.width - self._btn_row_width) < 12:
                return
            self._btn_row_width = e.width
            self.cfg_summary_lbl.configure(wraplength=max(200, int(e.width / max(1.0, self.app.dpi_scale)) - 220))

        btn_row.bind("<Configure>", _on_btn_row_resize)

        center = ctk.CTkFrame(container, **card_kwargs(12))
        center.pack(fill="both", expand=True)
        inner = ctk.CTkFrame(center, fg_color="transparent")
        inner.place(relx=0.5, rely=0.5, anchor="center", relwidth=0.88)

        self.scan_icon = ctk.CTkLabel(inner, text="///", font=("Consolas", 26, "bold"), text_color=COLORS["text_muted"])
        self.scan_icon.pack(pady=(0, 8))
        self.title_label = ctk.CTkLabel(inner, text="Prêt à inspecter votre poste", font=FONTS["heading"], text_color=COLORS["text_primary"])
        self.title_label.pack(pady=(0, 4))
        self.phase_label = ctk.CTkLabel(inner, text="Sélectionnez un mode ci-dessus puis lancez l'analyse.", font=FONTS["body"], text_color=COLORS["text_secondary"])
        self.phase_label.pack(pady=(0, 18))

        self.progress_bar = ctk.CTkProgressBar(inner, height=8, progress_color=COLORS["primary"], fg_color=COLORS["border"], corner_radius=4)
        self.progress_bar.pack(fill="x", padx=48, pady=(0, 6))
        self.progress_bar.set(0)
        self.progress_pct = ctk.CTkLabel(inner, text="0 %", font=FONTS["body_bold"], text_color=COLORS["text_primary"])
        self.progress_pct.pack(pady=(0, 8))
        self.file_label = ctk.CTkLabel(inner, text="", font=FONTS["small"], text_color=COLORS["text_muted"], wraplength=620)
        self.file_label.pack(pady=(0, 14))

        stats = ctk.CTkFrame(inner, fg_color=COLORS["bg_dark"], corner_radius=10, border_width=1, border_color=COLORS["border"])
        stats.pack(fill="x", pady=(0, 16))
        si = ctk.CTkFrame(stats, fg_color="transparent")
        si.pack(fill="x", padx=20, pady=16)
        si.columnconfigure((0, 1, 2, 3), weight=1)

        self.lbl_traversed = ctk.CTkLabel(si, text="0", font=FONTS["subheading"], text_color=COLORS["text_primary"])
        self.lbl_traversed.grid(row=0, column=0)
        ctk.CTkLabel(si, text="Fichiers inspectés", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=0)

        self.lbl_detected = ctk.CTkLabel(si, text="0", font=FONTS["subheading"], text_color=COLORS["text_primary"])
        self.lbl_detected.grid(row=0, column=1)
        ctk.CTkLabel(si, text="Fichiers détectés", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=1)

        self.lbl_space = ctk.CTkLabel(si, text="0 o", font=FONTS["subheading"], text_color=COLORS["text_primary"])
        self.lbl_space.grid(row=0, column=2)
        ctk.CTkLabel(si, text="Espace récupérable", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=2)

        self.lbl_time = ctk.CTkLabel(si, text="00:00", font=FONTS["subheading"], text_color=COLORS["text_primary"])
        self.lbl_time.grid(row=0, column=3)
        ctk.CTkLabel(si, text="Temps écoulé", font=FONTS["tiny"], text_color=COLORS["text_muted"]).grid(row=1, column=3)

        self.perm_label = ctk.CTkLabel(inner, text="", font=FONTS["tiny"], text_color=COLORS["text_muted"])
        self.perm_label.pack(pady=(0, 10))

        self.action_btn = ctk.CTkButton(
            inner,
            text="Voir les résultats actuels",
            font=FONTS["body_bold"],
            height=42,
            width=300,
            corner_radius=8,
            **secondary_btn_kwargs(),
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
            self.scan_icon.configure(text="...")
            self.action_btn.configure(text="Annuler l'analyse", **secondary_btn_kwargs(), command=self.app.scanner.cancel)
        else:
            self.start_btn.configure(state="normal")

    def _animate_dots(self):
        if not self.winfo_exists() or not self.app.scanner.is_scanning:
            return
        self._dots = (self._dots + 1) % 4
        self.title_label.configure(text="Analyse en cours" + "." * self._dots)
        self.after(450, self._animate_dots)

    def _set_if_changed(self, key: str, widget, text: str) -> None:
        # Chaque configure() d'un widget CustomTkinter redessine son canvas : ne le faire
        # que si la valeur affichée change vraiment.
        if self._shown.get(key) != text:
            self._shown[key] = text
            widget.configure(text=text)

    def _poll(self):
        if not self.winfo_exists():
            return
        sc = self.app.scanner
        if not hasattr(self, "_shown"):
            self._shown: Dict[str, Any] = {}
        self._set_if_changed("trav", self.lbl_traversed, f"{sc.files_traversed:,}".replace(",", " "))
        self._set_if_changed("det", self.lbl_detected, f"{sc.files_detected:,}".replace(",", " "))
        self._set_if_changed("space", self.lbl_space, human_size(sc.total_size))
        elapsed = int(time.time() - self.start_time) if self.start_time else 0
        m, s = divmod(elapsed, 60)
        self._set_if_changed("time", self.lbl_time, f"{m:02d}:{s:02d}")
        self._set_if_changed("phase", self.phase_label, sc.phase_label)
        p = min(max(sc.progress, 0.0), 1.0)
        pct_txt = f"{int(p * 100)} %"
        if self._shown.get("pct") != pct_txt:
            self.progress_bar.set(p)
        self._set_if_changed("pct", self.progress_pct, pct_txt)
        if sc.current_file:
            self._set_if_changed("file", self.file_label, truncate_middle(sc.current_file, 85))
        if sc.permission_skipped > 0:
            self._set_if_changed("perm", self.perm_label, f"{sc.permission_skipped} éléments protégés ignorés (mode standard)")

        if sc.is_scanning:
            self.after(150, self._poll)
        else:
            self._on_complete()

    def _on_complete(self):
        sc = self.app.scanner
        self._set_running_ui(False)
        self.app.refresh_sidebar_status()
        if sc.was_cancelled:
            self.title_label.configure(text="Analyse interrompue")
            self.scan_icon.configure(text="—")
        else:
            self.title_label.configure(text=f"Analyse terminée en {sc.duration_sec} s")
            self.scan_icon.configure(text="✓")
        self.progress_bar.set(1.0)
        self.progress_pct.configure(text="100 %")
        self.file_label.configure(text="")
        total = len(sc.results)
        self.lbl_traversed.configure(text=f"{sc.files_traversed:,}".replace(",", " "))
        self.lbl_detected.configure(text=f"{total:,}".replace(",", " "))
        self.lbl_space.configure(text=human_size(sc.total_size))
        self.action_btn.configure(
            text=f"Examiner les {total:,} éléments détectés".replace(",", " "),
            border_width=0,
            **primary_btn_kwargs(),
            command=lambda: self.app.show_page("results"),
        )


# ╔══════════════════════════════════════════════════════════════╗
# ║  PAGE RÉSULTATS — EXPLORATEUR INTERACTIF                     ║
# ╚══════════════════════════════════════════════════════════════╝


class ResultsPage(ctk.CTkFrame):
    """Affiche TOUS les fichiers détectés avec recherche, filtres, tri, inspection et suppression."""

    _COL_SPECS = [
        ("sel", "☑", 40, "center"),
        ("name", "Nom", 165, "w"),
        ("category", "Catégorie", 165, "w"),
        ("size", "Taille", 86, "e"),
        ("modified", "Modifié", 126, "center"),
        ("risk", "Risque", 72, "center"),
        ("advice", "Conseil local", 185, "w"),
        ("reason", "Raison de détection", 250, "w"),
        ("path", "Chemin complet", 400, "w"),
    ]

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
        self._last_inspected: Optional[DetectedFile] = None
        self._advice_cache: Dict[tuple, FileAdvice] = {}
        self._search_index: Dict[int, str] = {}
        self._render_job: Optional[str] = None
        self._render_token = 0
        self._inspector_width = 0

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

    def destroy(self):
        # Annuler l'insertion différée des lignes : évite des callbacks Tcl orphelins
        if self._render_job is not None:
            try:
                self.after_cancel(self._render_job)
            except Exception:
                pass
            self._render_job = None
        super().destroy()

    def _show_empty(self):
        c = ctk.CTkFrame(self, fg_color="transparent")
        c.place(relx=0.5, rely=0.45, anchor="center")
        ctk.CTkLabel(c, text="—", font=FONTS["icon_large"], text_color=COLORS["text_muted"]).pack()
        ctk.CTkLabel(c, text="Aucun fichier détecté pour l'instant", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(pady=(10, 5))
        ctk.CTkLabel(c, text="Lancez une analyse pour inspecter votre poste et lister les fichiers fantômes ou inutilisés.", font=FONTS["body"], text_color=COLORS["text_secondary"]).pack()
        ctk.CTkButton(c, text="Aller à l'analyse", font=FONTS["body_bold"], height=42, width=200, corner_radius=8, **primary_btn_kwargs(), command=lambda: self.app.show_page("scan")).pack(pady=20)

    def _build(self):
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.pack(fill="x", padx=24, pady=(14, 6))

        title_row = ctk.CTkFrame(header, fg_color="transparent")
        title_row.pack(fill="x")
        total = len(self.app.scanner.results)
        size_txt = human_size(self.app.scanner.total_size)
        trav_txt = f"{self.app.scanner.files_traversed:,}".replace(",", " ")

        right_h = ctk.CTkFrame(title_row, fg_color="transparent")
        right_h.pack(side="right")
        ctk.CTkButton(right_h, text="Export CSV", width=100, height=32, font=FONTS["small"], corner_radius=7, **secondary_btn_kwargs(), command=lambda: self._export("csv")).pack(side="left", padx=3)
        ctk.CTkButton(right_h, text="Export JSON", width=106, height=32, font=FONTS["small"], corner_radius=7, **secondary_btn_kwargs(), command=lambda: self._export("json")).pack(side="left", padx=3)
        ctk.CTkButton(right_h, text="Re-scanner", width=102, height=32, font=FONTS["small"], corner_radius=7, **secondary_btn_kwargs(), command=lambda: self.app.show_page("scan")).pack(side="left", padx=3)

        left_h = ctk.CTkFrame(title_row, fg_color="transparent")
        left_h.pack(side="left", fill="x", expand=True)
        ctk.CTkLabel(left_h, text="Explorateur des fichiers détectés", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w")
        ctk.CTkLabel(
            left_h,
            text=f"{total:,} éléments détectés  •  {size_txt} récupérables  •  {trav_txt} fichiers inspectés".replace(",", " "),
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w")

        cats_strip = ctk.CTkScrollableFrame(
            self,
            orientation="horizontal",
            height=64,
            fg_color="transparent",
            scrollbar_button_color=COLORS["scrollbar"],
            scrollbar_button_hover_color=COLORS["text_muted"],
        )
        cats_strip.pack(fill="x", padx=24, pady=(2, 6))

        stats = self.app.scanner.get_category_stats()
        self.cat_option_map: Dict[str, Optional[str]] = {"Toutes les catégories": None}
        cat_options = ["Toutes les catégories"]

        ctk.CTkButton(
            cats_strip,
            text=f"Tout ({total:,})".replace(",", " "),
            height=40,
            corner_radius=8,
            font=FONTS["small_bold"],
            **secondary_btn_kwargs(),
            command=lambda: self._quick_cat_filter("Toutes les catégories"),
        ).pack(side="left", padx=(0, 6))

        for st in stats:
            opt_lbl = f"{st['name']} ({st['count']} • {st['size_human']})"
            cat_options.append(opt_lbl)
            self.cat_option_map[opt_lbl] = st["id"]
            ctk.CTkButton(
                cats_strip,
                text=f"{st['name']}\n{st['count']} • {st['size_human']}",
                height=42,
                corner_radius=8,
                font=FONTS["tiny"],
                fg_color=COLORS["bg_card"],
                hover_color=COLORS["bg_card_hover"],
                text_color=COLORS["text_primary"],
                border_width=1,
                border_color=COLORS["border"],
                command=lambda lbl=opt_lbl: self._quick_cat_filter(lbl),
            ).pack(side="left", padx=4)

        toolbar = ctk.CTkFrame(self, **card_kwargs(10))
        toolbar.pack(fill="x", padx=24, pady=(0, 8))

        row1 = ctk.CTkFrame(toolbar, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(10, 6))

        ctk.CTkOptionMenu(row1, variable=self.size_filter_var, values=["Toutes tailles", "≥ 100 Ko", "≥ 1 Mo", "≥ 10 Mo", "≥ 100 Mo"], width=122, height=34, **optionmenu_kwargs(), command=lambda _: self._apply_filters()).pack(side="right", padx=(4, 0))
        ctk.CTkOptionMenu(row1, variable=self.risk_filter_var, values=["Tous les risques", "Faible risque", "Modéré", "À vérifier"], width=136, height=34, **optionmenu_kwargs(), command=lambda _: self._apply_filters()).pack(side="right", padx=4)
        ctk.CTkOptionMenu(row1, variable=self.cat_filter_var, values=cat_options, width=195, height=34, **optionmenu_kwargs(), command=lambda _: self._apply_filters()).pack(side="right", padx=4)
        ctk.CTkButton(row1, text="✕", width=32, height=34, font=FONTS["small"], **secondary_btn_kwargs(), command=self._clear_search).pack(side="right", padx=(0, 4))

        self.search_entry = ctk.CTkEntry(
            row1,
            placeholder_text="Rechercher par nom, chemin ou raison…",
            placeholder_text_color=COLORS["text_secondary"],
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            height=34,
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(0, 4))
        bind_entry_with_var(self.search_entry, self.search_var, on_change=self._on_search_key)

        row2 = ctk.CTkFrame(toolbar, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(0, 10))

        pag = ctk.CTkFrame(row2, fg_color="transparent")
        pag.pack(side="right")
        ctk.CTkOptionMenu(pag, variable=self.page_size_var, values=["500 / page", "1 000 / page", "5 000 / page", "Tout afficher"], width=112, height=28, font=FONTS["tiny"], **optionmenu_kwargs(), command=self._on_page_size_change).pack(side="left", padx=(0, 6))
        ctk.CTkButton(pag, text="‹", width=28, height=28, font=FONTS["small_bold"], **secondary_btn_kwargs(), command=self._prev_page).pack(side="left", padx=2)
        self.page_lbl = ctk.CTkLabel(pag, text="P. 1/1", font=FONTS["tiny"], text_color=COLORS["text_secondary"], width=94)
        self.page_lbl.pack(side="left", padx=3)
        ctk.CTkButton(pag, text="›", width=28, height=28, font=FONTS["small_bold"], **secondary_btn_kwargs(), command=self._next_page).pack(side="left", padx=(2, 0))

        ctk.CTkButton(row2, text="Sans risque", height=28, width=102, font=FONTS["tiny"], **secondary_btn_kwargs(), command=self._select_safe_only).pack(side="left", padx=(0, 4))
        ctk.CTkButton(row2, text="Tout cocher", height=28, width=98, font=FONTS["tiny"], **secondary_btn_kwargs(), command=self._select_filtered).pack(side="left", padx=4)
        ctk.CTkButton(row2, text="Tout décocher", height=28, width=108, font=FONTS["tiny"], **secondary_btn_kwargs(), command=self._deselect_filtered).pack(side="left", padx=4)
        ctk.CTkButton(row2, text="Inverser", height=28, width=76, font=FONTS["tiny"], **secondary_btn_kwargs(), command=self._invert_filtered).pack(side="left", padx=4)

        # Empiler la barre d'action et l'inspecteur AVANT table_wrap pour qu'ils ne soient jamais rognés à 700px de hauteur
        action_bar = ctk.CTkFrame(self, fg_color=COLORS["bg_sidebar"], height=64, corner_radius=0)
        action_bar.pack(fill="x", side="bottom")
        action_bar.pack_propagate(False)
        ctk.CTkFrame(action_bar, height=1, fg_color=COLORS["border"]).pack(fill="x", side="top")
        ab = ctk.CTkFrame(action_bar, fg_color="transparent")
        ab.pack(fill="both", expand=True, padx=24)

        self.selected_label = ctk.CTkLabel(ab, text="", font=FONTS["body_bold"], text_color=COLORS["text_primary"])
        self.selected_label.pack(side="left", pady=14)

        self.clean_btn = ctk.CTkButton(ab, text="Supprimer la sélection", font=FONTS["body_bold"], height=40, width=280, corner_radius=8, **primary_btn_kwargs(), command=self._ask_clean)
        self.clean_btn.pack(side="right", pady=12)

        self.inspector = ctk.CTkFrame(self, height=68, **card_kwargs(10))
        self.inspector.pack(fill="x", side="bottom", padx=24, pady=(0, 8))
        self.inspector.pack_propagate(False)
        insp_inner = ctk.CTkFrame(self.inspector, fg_color="transparent")
        insp_inner.pack(fill="both", expand=True, padx=14, pady=6)

        self.open_btn = ctk.CTkButton(insp_inner, text="Ouvrir", width=84, height=28, font=FONTS["tiny"], state="disabled", **secondary_btn_kwargs(), command=self._open_focused_in_explorer)
        self.open_btn.pack(side="right", padx=(6, 0))
        self.excl_btn = ctk.CTkButton(insp_inner, text="Exclure", width=84, height=28, font=FONTS["tiny"], state="disabled", **secondary_btn_kwargs(), command=self._exclude_focused)
        self.excl_btn.pack(side="right", padx=(8, 0))
        self.inspector_lbl = ctk.CTkLabel(
            insp_inner,
            text="Cliquez sur ☑ (ou Espace) pour cocher/décocher. Double-clic pour ouvrir dans l'Explorateur.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self.inspector_lbl.pack(side="left", fill="x", expand=True)
        self.inspector.bind("<Configure>", self._on_inspector_resize)

        table_wrap = ctk.CTkFrame(self, **card_kwargs(10))
        table_wrap.pack(fill="both", expand=True, padx=24, pady=(0, 8))

        cols = tuple(spec[0] for spec in self._COL_SPECS)
        self.tree = ttk.Treeview(table_wrap, columns=cols, show="headings", style="PCMopping.Treeview", selectmode="extended")
        for cid, title, w, anchor in self._COL_SPECS:
            self.tree.heading(cid, text=title, command=lambda c=cid: self._sort_by(c))
            self.tree.column(cid, width=self.app.px(w), minwidth=self.app.px(42), anchor=anchor, stretch=(cid == "path"))
        self._update_sort_headings()

        self.tree.tag_configure("low", foreground=COLORS["text_primary"])
        self.tree.tag_configure("medium", foreground=COLORS["text_secondary"])
        self.tree.tag_configure("high", foreground=COLORS["primary"])

        attach_tree_scrollbars(table_wrap, self.tree)

        self.tree.bind("<Button-1>", self._on_tree_click)
        self.tree.bind("<Double-1>", self._on_tree_double_click)
        self.tree.bind("<Button-3>", self._on_right_click)
        self.tree.bind("<<TreeviewSelect>>", self._on_tree_select)
        self.tree.bind("<space>", self._on_space_toggle)

        self.ctx_menu = tk.Menu(self, tearoff=0, bg=COLORS["bg_sidebar"], fg=COLORS["text_primary"], activebackground=COLORS["bg_card_hover"], activeforeground=COLORS["text_primary"])
        self.ctx_menu.add_command(label="☑ Cocher / Décocher la sélection", command=self._toggle_highlighted_rows)
        self.ctx_menu.add_command(label="Ouvrir dans l'Explorateur", command=self._open_focused_in_explorer)
        self.ctx_menu.add_command(label="Copier le chemin", command=self._copy_focused_path)
        self.ctx_menu.add_separator()
        self.ctx_menu.add_command(label="Ajouter aux exclusions (liste blanche)", command=self._exclude_focused)
        self.ctx_menu.add_command(label="Supprimer cet élément uniquement", command=self._delete_focused_only)

    def _clear_search(self):
        self.search_var.set("")
        self._apply_filters()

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

    def _get_advice(self, item: DetectedFile) -> FileAdvice:
        key = (item.path, item.category_id, item.size, item.modified)
        advice = self._advice_cache.get(key)
        if advice is None:
            advice = advise_file(item)
            self._advice_cache[key] = advice
        return advice

    def _haystack(self, f: DetectedFile) -> str:
        key = id(f)
        hay = self._search_index.get(key)
        if hay is None:
            hay = f"{f.path}\n{f.reason}\n{f.category_name}\n{self._get_advice(f).verdict}".casefold()
            self._search_index[key] = hay
        return hay

    def _apply_filters(self):
        q = self.search_var.get().strip().lower()
        cat_id = self.cat_option_map.get(self.cat_filter_var.get())
        risk_val = {"Faible risque": "low", "Modéré": "medium", "À vérifier": "high"}.get(self.risk_filter_var.get())
        min_sz = {"≥ 100 Ko": 100 * 1024, "≥ 1 Mo": 1024 * 1024, "≥ 10 Mo": 10 * 1024 * 1024, "≥ 100 Mo": 100 * 1024 * 1024}.get(self.size_filter_var.get(), 0)

        items = []
        for f in self.app.scanner.results:
            if cat_id and f.category_id != cat_id:
                continue
            if risk_val and f.risk != risk_val:
                continue
            if min_sz and f.size < min_sz:
                continue
            if q and q not in self._haystack(f):
                continue
            items.append(f)

        self.filtered_items = items
        self.page_index = 0
        self._sort_filtered()
        self._render_table()
        self._update_selection_summary()

    def _update_sort_headings(self):
        for cid, title, _, _ in self._COL_SPECS:
            suffix = (" ▼" if self.sort_desc else " ▲") if cid == self.sort_col else ""
            self.tree.heading(cid, text=title + suffix)

    def _sort_by(self, col: str):
        if self.sort_col == col:
            self.sort_desc = not self.sort_desc
        else:
            self.sort_col = col
            self.sort_desc = col in ("size", "modified", "sel")
        self._update_sort_headings()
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
            "advice": lambda f: (self._get_advice(f).verdict, -self._get_advice(f).confidence),
            "reason": lambda f: f.reason.lower(),
            "path": lambda f: f.path.lower(),
        }
        self.filtered_items.sort(key=key_funcs.get(self.sort_col, lambda f: f.size), reverse=self.sort_desc)

    _RENDER_FIRST_CHUNK = 400
    _RENDER_CHUNK = 800

    def _render_table(self):
        if self._render_job is not None:
            try:
                self.after_cancel(self._render_job)
            except Exception:
                pass
            self._render_job = None
        self._render_token += 1
        self.tree.delete(*self.tree.get_children())
        self.iid_to_item.clear()

        total = len(self.filtered_items)
        total_pages = max(1, (total + self.page_size - 1) // self.page_size)
        if self.page_index >= total_pages:
            self.page_index = max(0, total_pages - 1)

        start = self.page_index * self.page_size
        end = min(total, start + self.page_size)
        page_items = self.filtered_items[start:end]
        self.page_lbl.configure(text=f"P. {self.page_index + 1}/{total_pages} ({total:,})".replace(",", " "))
        # Première tranche immédiate (visible), le reste par lots via after() : l'interface
        # reste réactive même avec « Tout afficher » sur des centaines de milliers de lignes.
        first = self._RENDER_FIRST_CHUNK
        self._insert_rows(page_items, 0, min(first, len(page_items)))
        if len(page_items) > first:
            self._schedule_rows(page_items, first, self._render_token)

    _RISK_LABELS = {"low": "Faible", "medium": "Modéré", "high": "Vérifier"}

    def _insert_rows(self, page_items: List[DetectedFile], begin: int, end: int) -> None:
        insert = self.tree.insert
        for idx in range(begin, end):
            f = page_items[idx]
            iid = str(idx)
            self.iid_to_item[iid] = f
            advice = self._get_advice(f)
            insert(
                "",
                "end",
                iid=iid,
                values=(
                    "☑" if f.selected else "☐",
                    f.filename,
                    f.category_name,
                    f.size_human,
                    f.modified_date,
                    self._RISK_LABELS.get(f.risk, f.risk),
                    f"{advice.verdict} ({advice.confidence}/100)",
                    f.reason,
                    f.path,
                ),
                tags=(f.risk,),
            )

    def _schedule_rows(self, page_items: List[DetectedFile], begin: int, token: int) -> None:
        def _step():
            self._render_job = None
            if token != self._render_token or not self.winfo_exists():
                return
            end = min(len(page_items), begin + self._RENDER_CHUNK)
            self._insert_rows(page_items, begin, end)
            if end < len(page_items):
                self._schedule_rows(page_items, end, token)

        self._render_job = self.after(1, _step)

    def _refresh_selection_cells(self) -> None:
        """Met à jour la seule colonne ☑ des lignes affichées (sans reconstruire le tableau)."""
        tree_set = self.tree.set
        for iid, item in self.iid_to_item.items():
            tree_set(iid, "sel", "☑" if item.selected else "☐")
        self._update_selection_summary()

    def _on_tree_click(self, event):
        if self.tree.identify("region", event.x, event.y) != "cell" or self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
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

    def _on_inspector_resize(self, event):
        if abs(event.width - self._inspector_width) < 8:
            return
        self._inspector_width = event.width
        self._refresh_inspector_label()

    def _refresh_inspector_label(self):
        if not self.winfo_exists() or not self._last_inspected:
            return
        item = self._last_inspected
        avail_px = max(260, self.inspector.winfo_width() / max(1.0, self.app.dpi_scale) - 220)
        max_chars = max(40, int(avail_px / 7.0))
        advice = self._get_advice(item)
        meta_txt = f"{item.size_human}  •  Accédé : {item.accessed_date}  •  {truncate_middle(item.reason, 36)}"
        path_cap = max(20, min(68, max_chars - len(meta_txt) - 6))
        explanation = (
            f"Conseil local : {advice.verdict} — indice heuristique {advice.confidence}/100. "
            f"{advice.explanation}"
        )
        self.inspector_lbl.configure(
            text=f"{truncate_middle(item.path, path_cap)}  •  {meta_txt}\n{explanation}",
            wraplength=max(320, self.inspector.winfo_width() - self.app.px(370)),
        )

    def _on_tree_select(self, _event=None):
        item = self._get_focused_item()
        self._last_inspected = item
        if not item:
            self.open_btn.configure(state="disabled")
            self.excl_btn.configure(state="disabled")
            return
        self.open_btn.configure(state="normal")
        self.excl_btn.configure(state="normal")
        self._refresh_inspector_label()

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
        self.app.scanner.results = [f for f in self.app.scanner.results if os.path.normcase(os.path.normpath(f.path)) != norm]
        self.app.scanner.total_size = sum(f.size for f in self.app.scanner.results)
        self.app.scanner.files_detected = len(self.app.scanner.results)
        self._search_index.clear()
        self.app.refresh_sidebar_status()
        self._apply_filters()

    def _delete_focused_only(self):
        item = self._get_focused_item()
        if item:
            ConfirmDialog(self, self.app, [item])

    def _select_safe_only(self):
        # « Sans risque » = risque faible ET pas jugé important par le conseiller local
        for f in self.app.scanner.results:
            f.selected = f.risk == "low" and self._get_advice(f).verdict != "Important — Conserver"
        self._refresh_selection_cells()

    def _select_filtered(self):
        for f in self.filtered_items:
            f.selected = True
        self._refresh_selection_cells()

    def _deselect_filtered(self):
        for f in self.filtered_items:
            f.selected = False
        self._refresh_selection_cells()

    def _invert_filtered(self):
        for f in self.filtered_items:
            f.selected = not f.selected
        self._refresh_selection_cells()

    def _update_selection_summary(self):
        sel_files = [f for f in self.app.scanner.results if f.selected]
        sel_size = sum(f.size for f in sel_files)
        med_high = sum(1 for f in sel_files if f.risk in ("medium", "high"))
        warn_txt = f"  (dont {med_high} modéré/à vérifier)" if med_high else ""
        self.selected_label.configure(text=f"☑ {len(sel_files):,} sélectionnés  •  {human_size(sel_size)}{warn_txt}".replace(",", " "))
        if sel_files:
            self.clean_btn.configure(state="normal", text=f"Supprimer ({len(sel_files):,} • {human_size(sel_size)})".replace(",", " "))
        else:
            self.clean_btn.configure(state="disabled", text="Aucun élément sélectionné")

    def _export(self, fmt: str):
        items = self.filtered_items or self.app.scanner.results
        if not items:
            return
        ext = ".csv" if fmt == "csv" else ".json"
        out_path = filedialog.asksaveasfilename(title=f"Exporter les résultats en {fmt.upper()}", defaultextension=ext, initialfile=f"pcmopping_audit{ext}", filetypes=[(fmt.upper(), f"*{ext}")])
        if not out_path:
            return
        try:
            if fmt == "csv":
                with open(out_path, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.writer(f, delimiter=";")
                    writer.writerow(
                        [
                            "Selectionne",
                            "Nom",
                            "Categorie",
                            "Taille_octets",
                            "Taille",
                            "Modifie",
                            "Accede",
                            "Risque",
                            "Conseil_local",
                            "Confiance_heuristique",
                            "Explication_conseil",
                            "Raison",
                            "Chemin",
                        ]
                    )
                    for it in items:
                        advice = self._get_advice(it)
                        writer.writerow(
                            [
                                sanitize_csv_cell(v)
                                for v in (
                                    it.selected,
                                    it.filename,
                                    it.category_name,
                                    it.size,
                                    it.size_human,
                                    it.modified_date,
                                    it.accessed_date,
                                    it.risk,
                                    advice.verdict,
                                    advice.confidence,
                                    advice.explanation,
                                    it.reason,
                                    it.path,
                                )
                            ]
                        )
            else:
                payload = []
                for it in items:
                    advice = self._get_advice(it)
                    payload.append(
                        {
                            "selected": it.selected,
                            "name": it.filename,
                            "category": it.category_name,
                            "size": it.size,
                            "modified": it.modified_date,
                            "accessed": it.accessed_date,
                            "risk": it.risk,
                            "local_advice": advice.verdict,
                            "heuristic_confidence": advice.confidence,
                            "advice_explanation": advice.explanation,
                            "reason": it.reason,
                            "path": it.path,
                        }
                    )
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
# ║  DIALOGUES DE CONFIRMATION & PROGRESSION                     ║
# ╚══════════════════════════════════════════════════════════════╝


class ConfirmDialog(ctk.CTkToplevel):
    """Dialogue de confirmation monochrome avec choix du mode de suppression."""

    def __init__(self, parent, app: PCMoppingApp, files: List[DetectedFile]):
        super().__init__(parent)
        self.title("Confirmer le nettoyage")
        self.geometry("560x410")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["bg_dark"])
        self.app = app
        self.parent_page = parent
        self.files = files

        self.grab_set()
        self.transient(parent)
        self.focus_force()

        self.update_idletasks()
        scale = getattr(app, "dpi_scale", 1.0)
        x = int(parent.winfo_rootx() / scale) + int(parent.winfo_width() / scale) // 2 - 280
        y = int(parent.winfo_rooty() / scale) + int(parent.winfo_height() / scale) // 2 - 205
        self.geometry(f"+{max(10, x)}+{max(10, y)}")

        c = ctk.CTkFrame(self, fg_color="transparent")
        c.pack(fill="both", expand=True, padx=24, pady=20)

        total_size = sum(f.size for f in files)
        low_cnt = sum(1 for f in files if f.risk == "low")
        med_cnt = sum(1 for f in files if f.risk == "medium")
        high_cnt = sum(1 for f in files if f.risk == "high")

        ctk.CTkLabel(c, text="CONFIRMATION", font=("Segoe UI", 10, "bold"), text_color=COLORS["text_muted"]).pack(pady=(0, 6))
        ctk.CTkLabel(c, text=f"Traiter {len(files):,} élément(s) ?\nTaille totale : {human_size(total_size)}".replace(",", " "), font=FONTS["subheading"], text_color=COLORS["text_primary"], justify="center").pack(pady=(0, 6))
        ctk.CTkLabel(c, text=f"{low_cnt} sans risque   •   {med_cnt} modéré(s)   •   {high_cnt} à vérifier", font=FONTS["small"], text_color=COLORS["text_secondary"]).pack(pady=(0, 14))

        policy = app.managed_policy
        retention = policy.quarantine_retention_days or app.config_data.quarantine_retention_days
        default_mode = (
            "trash"
            if (HAS_SEND2TRASH and app.config_data.use_trash and not policy.require_quarantine)
            else "quarantine"
        )
        self.delete_mode = ctk.StringVar(value=default_mode)

        modes_box = ctk.CTkFrame(c, **card_kwargs(10))
        modes_box.pack(fill="x", pady=(0, 16))
        mi = ctk.CTkFrame(modes_box, fg_color="transparent")
        mi.pack(fill="x", padx=14, pady=12)

        modes = [(f"Quarantaine PCMopping (restaurable pendant {retention} jours)", "quarantine")]
        if not policy.require_quarantine:
            if HAS_SEND2TRASH:
                modes.append(("Corbeille Windows (restaurable depuis Windows)", "trash"))
            if not policy.disable_permanent_delete:
                modes.append(("Suppression définitive standard", "permanent"))
            if not policy.disable_secure_wipe:
                modes.extend(
                    [
                        ("Broyeur sécurisé (1 passe + suppression)", "shred1"),
                        ("Broyeur DoD (3 passes + suppression)", "shred3"),
                    ]
                )
        for label, mode in modes:
            ctk.CTkRadioButton(
                mi,
                text=label,
                variable=self.delete_mode,
                value=mode,
                font=FONTS["small"],
                **radio_kwargs(),
            ).pack(anchor="w", pady=3)

        bf = ctk.CTkFrame(c, fg_color="transparent")
        bf.pack(fill="x", pady=(6, 0))
        ctk.CTkButton(bf, text="Annuler", font=FONTS["body_bold"], width=180, height=40, corner_radius=8, **secondary_btn_kwargs(), command=self.destroy).pack(side="left", expand=True, padx=6)
        ctk.CTkButton(bf, text="Confirmer", font=FONTS["body_bold"], width=180, height=40, corner_radius=8, **primary_btn_kwargs(), command=self._confirm).pack(side="right", expand=True, padx=6)

    def _confirm(self):
        mode = self.delete_mode.get()
        try:
            self.app.managed_policy.check_deletion_mode(mode)
        except PolicyConfigurationError as exc:
            messagebox.showwarning("Action restreinte", str(exc))
            return
        self.destroy()
        CleaningProgress(self.parent_page, self.app, self.files, mode)


class CleaningProgress(ctk.CTkToplevel):
    """Fenêtre de progression du nettoyage avec rapport d'erreurs détaillé."""

    def __init__(self, parent, app: PCMoppingApp, files: List[DetectedFile], delete_mode: str = "trash"):
        super().__init__(parent)
        self.title("Nettoyage en cours…")
        self.geometry("580x410")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["bg_dark"])
        self.app = app
        self.files = files
        self.delete_mode = delete_mode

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
        scale = getattr(app, "dpi_scale", 1.0)
        x = int(parent.winfo_rootx() / scale) + int(parent.winfo_width() / scale) // 2 - 290
        y = int(parent.winfo_rooty() / scale) + int(parent.winfo_height() / scale) // 2 - 205
        self.geometry(f"+{max(10, x)}+{max(10, y)}")

        c = ctk.CTkFrame(self, fg_color="transparent")
        c.pack(fill="both", expand=True, padx=24, pady=18)

        self.status_lbl = ctk.CTkLabel(c, text="Traitement en cours…", font=FONTS["subheading"], text_color=COLORS["text_primary"])
        self.status_lbl.pack(pady=(6, 12))
        self.pb = ctk.CTkProgressBar(c, height=8, progress_color=COLORS["primary"], fg_color=COLORS["border"], corner_radius=4)
        self.pb.pack(fill="x", padx=12, pady=(0, 8))
        self.pb.set(0)
        self.detail_lbl = ctk.CTkLabel(c, text="", font=FONTS["small"], text_color=COLORS["text_secondary"])
        self.detail_lbl.pack(pady=(0, 4))
        self.stats_lbl = ctk.CTkLabel(c, text="", font=FONTS["body"], text_color=COLORS["text_muted"])
        self.stats_lbl.pack(pady=(0, 10))

        self.err_box = ctk.CTkTextbox(c, height=120, fg_color=COLORS["bg_card"], text_color=COLORS["text_secondary"], border_width=1, border_color=COLORS["border"], font=FONTS["tiny"])
        self.err_box.pack(fill="both", expand=True, pady=(0, 12))
        self.err_box.insert("1.0", "Journal de suppression prêt…\n")
        self.err_box.configure(state="disabled")

        self.close_btn = ctk.CTkButton(c, text="Fermer", font=FONTS["body_bold"], height=40, width=180, corner_radius=8, state="disabled", **primary_btn_kwargs(), command=self._close)
        self.close_btn.pack()

        threading.Thread(target=self._clean, daemon=True).start()
        self._poll()

    def _clean(self):
        files, kept = protect_last_copies(list(self.files))
        self._errors.extend(kept)
        ordered = sorted(files, key=lambda it: (not it.is_dir, -it.path.count("\\")))
        for idx, f in enumerate(ordered):
            self._current = idx + 1
            try:
                if not os.path.lexists(f.path):
                    self._deleted_paths.add(f.path)
                    continue
                result = clean_detected_item(
                    f,
                    self.delete_mode,
                    self.app.managed_policy,
                    retention_days=(
                        self.app.managed_policy.quarantine_retention_days
                        or self.app.config_data.quarantine_retention_days
                    ),
                    send_to_trash=_s2t if HAS_SEND2TRASH else None,
                )
                self._deleted += 1
                self._freed += result.bytes_freed
                self._deleted_paths.add(f.path)
            except AuditRecordAfterOperationError as e:
                self._deleted += 1
                if isinstance(e.operation_result, int):
                    self._freed += max(0, e.operation_result)
                self._deleted_paths.add(f.path)
                self._errors.append(f"{f.filename} : {e}")
            except (OSError, RuntimeError, ValueError) as e:
                self._errors.append(f"{f.filename} : {e}")
        self._done = True

    def _poll(self):
        if not self.winfo_exists():
            return
        self.pb.set(self._current / max(self._total, 1))
        self.detail_lbl.configure(text=f"Élément {self._current} / {self._total}")
        self.stats_lbl.configure(text=self._summary_text())
        if self._done:
            self._on_done()
        else:
            self.after(80, self._poll)

    def _on_done(self):
        self.status_lbl.configure(text="Traitement terminé")
        self.pb.set(1.0)
        self.close_btn.configure(state="normal")

        msg = self._summary_text()
        if self._errors:
            msg += f"  •  {len(self._errors)} ignoré(s)"
        self.stats_lbl.configure(text=msg, text_color=COLORS["text_primary"])

        self.err_box.configure(state="normal")
        self.err_box.delete("1.0", "end")
        if self._errors:
            self.err_box.insert("1.0", "\n".join(self._errors[:200]))
        else:
            self.err_box.insert("1.0", f"Aucun incident. {self._deleted} élément(s) nettoyé(s) avec succès.")
        self.err_box.configure(state="disabled")

        mode_lbl = {
            "quarantine": "Quarantaine",
            "trash": "Corbeille Windows",
            "permanent": "Définitif",
            "shred1": "Broyeur 1-passe",
            "shred3": "Broyeur 3-passes DoD",
        }.get(self.delete_mode, self.delete_mode)
        self.app.config_data.add_history_entry(
            action_type=f"Nettoyeur PC ({self.app.scanner.scan_mode})",
            deleted_count=self._deleted,
            freed_bytes=self._freed,
            error_count=len(self._errors),
            detail=mode_lbl,
        )

    def _summary_text(self) -> str:
        processed = "mis en quarantaine" if self.delete_mode == "quarantine" else "traités"
        return (
            f"{self._deleted:,} {processed}  •  {human_size(self._freed)} réellement libérés  •  "
            f"{len(self._errors)} erreur(s)"
        ).replace(",", " ")

    def _close(self):
        self.app.scanner.results = [f for f in self.app.scanner.results if f.path not in self._deleted_paths]
        self.app.scanner.total_size = sum(f.size for f in self.app.scanner.results)
        self.app.scanner.files_detected = len(self.app.scanner.results)
        self.destroy()
        self.app.show_page("results")
