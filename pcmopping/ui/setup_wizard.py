"""
PCMopping - Assistants graphiques modernes d'installation et de désinstallation locale
Palette monochrome minimaliste Noir / Blanc / Gris avec bascule Mode Jour / Mode Nuit.
"""

from __future__ import annotations

import os
import queue
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
from typing import Optional

import customtkinter as ctk

from pcmopping import __app_name__, __version__
from pcmopping.core.installer_ops import (
    InstallResult,
    can_write_install_dir,
    default_install_dir,
    find_bundled_payload,
    install_pcmopping,
    uninstall_pcmopping,
    validate_install_dir,
)
from pcmopping.core.scanner import human_size
from pcmopping.ui.theme import (
    COLORS,
    FONTS,
    bind_entry_with_var,
    card_kwargs,
    checkbox_kwargs,
    get_theme_mode,
    load_ui_theme,
    primary_btn_kwargs,
    save_ui_theme,
    secondary_btn_kwargs,
    set_theme_mode,
)


def _find_window_icon() -> Optional[str]:
    roots: list[str] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(meipass)
    if sys.executable:
        roots.append(os.path.dirname(os.path.abspath(sys.executable)))
    roots.append(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    for root in roots:
        for rel in ("assets/icon.ico", "icon.ico"):
            cand = os.path.join(root, rel)
            if os.path.isfile(cand):
                return cand
    return None


def _center_window(win: ctk.CTk, width: int, height: int) -> None:
    try:
        win.update_idletasks()
        sw = win.winfo_screenwidth()
        sh = win.winfo_screenheight()
        x = max(0, (sw - width) // 2)
        y = max(0, (sh - height) // 2)
        win.geometry(f"{width}x{height}+{x}+{y}")
    except Exception:
        win.geometry(f"{width}x{height}")


class SetupWizardApp(ctk.CTk):
    """Installateur graphique local pour PCMopping."""

    _WIN_W = 700
    _WIN_H = 520

    def __init__(self, payload_zip: Optional[str] = None, initial_install_dir: Optional[str] = None):
        super().__init__()
        self.payload_zip = payload_zip if payload_zip is not None else find_bundled_payload()
        self.dpi_scale = 1.0
        try:
            self.dpi_scale = max(1.0, float(self.winfo_fpixels("1i")) / 96.0)
        except Exception:
            self.dpi_scale = 1.0

        set_theme_mode(load_ui_theme(), self.dpi_scale)

        self.title(f"Installation — {__app_name__} {__version__}")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["bg_dark"])
        _center_window(self, self._WIN_W, self._WIN_H)

        ico = _find_window_icon()
        if ico:
            try:
                self.iconbitmap(ico)
            except Exception:
                pass

        self.install_dir_var = ctk.StringVar(value=initial_install_dir or default_install_dir())
        self.desktop_shortcut_var = ctk.BooleanVar(value=True)
        self.start_menu_shortcut_var = ctk.BooleanVar(value=True)
        self.launch_after_var = ctk.BooleanVar(value=True)

        self._step = "config"
        self._installing = False
        self._install_result: Optional[InstallResult] = None
        self._install_error: str = ""
        self._progress_val = 0.0
        self._progress_text = "Préparation de l'installation…"
        self._ui_queue: queue.Queue = queue.Queue()

        self._root_frame: Optional[ctk.CTkFrame] = None
        self._dir_entry: Optional[ctk.CTkEntry] = None
        self._status_lbl: Optional[ctk.CTkLabel] = None
        self._install_btn: Optional[ctk.CTkButton] = None
        self._pb: Optional[ctk.CTkProgressBar] = None
        self._pb_lbl: Optional[ctk.CTkLabel] = None
        self._poll_after_id: Optional[str] = None

        self._build_shell()
        self._after_poll()

    def destroy(self) -> None:
        if self._poll_after_id is not None:
            try:
                self.after_cancel(self._poll_after_id)
            except Exception:
                pass
            self._poll_after_id = None
        super().destroy()

    def _toggle_theme(self) -> None:
        if self._installing:
            return
        next_mode = "light" if get_theme_mode() == "dark" else "dark"
        set_theme_mode(next_mode, self.dpi_scale)
        save_ui_theme(next_mode)
        self.configure(fg_color=COLORS["bg_dark"])
        self._build_shell()

    def _build_shell(self) -> None:
        if self._root_frame is not None and self._root_frame.winfo_exists():
            self._root_frame.destroy()

        self._root_frame = ctk.CTkFrame(self, fg_color=COLORS["bg_dark"], corner_radius=0)
        self._root_frame.pack(fill="both", expand=True)

        header = ctk.CTkFrame(self._root_frame, fg_color=COLORS["bg_sidebar"], height=56, corner_radius=0)
        header.pack(fill="x")
        header.pack_propagate(False)
        h_in = ctk.CTkFrame(header, fg_color="transparent")
        h_in.pack(fill="both", expand=True, padx=24)

        ctk.CTkLabel(h_in, text="///", font=("Consolas", 16, "bold"), text_color=COLORS["text_muted"]).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(h_in, text=__app_name__, font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(side="left")
        ctk.CTkLabel(
            h_in,
            text=f"Installateur v{__version__}",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        ).pack(side="left", padx=(10, 0), pady=(2, 0))

        is_dark = get_theme_mode() == "dark"
        self.theme_toggle_btn = ctk.CTkButton(
            h_in,
            text="Mode Jour" if is_dark else "Mode Nuit",
            width=92,
            height=28,
            font=FONTS["tiny"],
            corner_radius=6,
            state="disabled" if self._installing else "normal",
            **secondary_btn_kwargs(),
            command=self._toggle_theme,
        )
        self.theme_toggle_btn.pack(side="right", pady=14)
        ctk.CTkFrame(self._root_frame, height=1, fg_color=COLORS["border"]).pack(fill="x")

        body = ctk.CTkFrame(self._root_frame, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=28, pady=20)

        if self._step == "config":
            self._render_config_step(body)
        elif self._step == "progress":
            self._render_progress_step(body)
        else:
            self._render_done_step(body)

    def _render_config_step(self, body: ctk.CTkFrame) -> None:
        ctk.CTkLabel(
            body,
            text="Installer PCMopping en local",
            font=FONTS["title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 4))
        ctk.CTkLabel(
            body,
            text="Choisissez l'emplacement d'installation ainsi que les raccourcis à créer sur cet ordinateur.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(0, 16))

        loc_card = ctk.CTkFrame(body, **card_kwargs(10))
        loc_card.pack(fill="x", pady=(0, 12))
        loc_in = ctk.CTkFrame(loc_card, fg_color="transparent")
        loc_in.pack(fill="x", padx=18, pady=14)

        ctk.CTkLabel(
            loc_in,
            text="Emplacement d'installation",
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 8))

        row = ctk.CTkFrame(loc_in, fg_color="transparent")
        row.pack(fill="x")
        ctk.CTkButton(
            row,
            text="Parcourir…",
            width=110,
            height=36,
            corner_radius=7,
            font=FONTS["small_bold"],
            **secondary_btn_kwargs(),
            command=self._browse_install_dir,
        ).pack(side="right", padx=(8, 0))

        self._dir_entry = ctk.CTkEntry(
            row,
            height=36,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=FONTS["small"],
        )
        self._dir_entry.pack(side="left", fill="x", expand=True)
        bind_entry_with_var(self._dir_entry, self.install_dir_var, on_change=self._refresh_path_status)

        self._status_lbl = ctk.CTkLabel(
            loc_in,
            text="",
            font=FONTS["tiny"],
            text_color=COLORS["text_secondary"],
            anchor="w",
            justify="left",
            wraplength=600,
        )
        self._status_lbl.pack(anchor="w", pady=(8, 0))

        sc_card = ctk.CTkFrame(body, **card_kwargs(10))
        sc_card.pack(fill="x", pady=(0, 14))
        sc_in = ctk.CTkFrame(sc_card, fg_color="transparent")
        sc_in.pack(fill="x", padx=18, pady=14)

        ctk.CTkLabel(
            sc_in,
            text="Raccourcis",
            font=FONTS["subheading"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(0, 8))

        ctk.CTkCheckBox(
            sc_in,
            text="Créer un raccourci sur le Bureau",
            variable=self.desktop_shortcut_var,
            font=FONTS["body"],
            **checkbox_kwargs(),
        ).pack(anchor="w", pady=4)
        ctk.CTkCheckBox(
            sc_in,
            text="Créer un raccourci dans le Menu Démarrer",
            variable=self.start_menu_shortcut_var,
            font=FONTS["body"],
            **checkbox_kwargs(),
        ).pack(anchor="w", pady=4)

        footer = ctk.CTkFrame(body, fg_color="transparent")
        footer.pack(side="bottom", fill="x", pady=(8, 0))

        ctk.CTkButton(
            footer,
            text="Annuler",
            width=120,
            height=40,
            corner_radius=8,
            font=FONTS["body"],
            **secondary_btn_kwargs(),
            command=self.destroy,
        ).pack(side="left")

        self._install_btn = ctk.CTkButton(
            footer,
            text="Installer",
            width=170,
            height=40,
            corner_radius=8,
            font=FONTS["body_bold"],
            **primary_btn_kwargs(),
            command=self._start_install,
        )
        self._install_btn.pack(side="right")

        self._refresh_path_status()

    def _browse_install_dir(self) -> None:
        current = self.install_dir_var.get().strip() or default_install_dir()
        initial = current if os.path.isdir(current) else os.path.dirname(current)
        if not os.path.isdir(initial):
            initial = os.path.expanduser("~")
        picked = filedialog.askdirectory(title="Choisir le dossier d'installation de PCMopping", initialdir=initial)
        if not picked:
            return
        picked_norm = os.path.normpath(os.path.abspath(picked))
        if os.path.basename(picked_norm).casefold() != __app_name__.casefold():
            if not os.path.isfile(os.path.join(picked_norm, "PCMopping.exe")):
                picked_norm = os.path.join(picked_norm, __app_name__)
        self.install_dir_var.set(picked_norm)
        self._refresh_path_status()

    def _refresh_path_status(self) -> None:
        if not self._status_lbl or not self._status_lbl.winfo_exists():
            return
        ok, norm_dir, err = validate_install_dir(self.install_dir_var.get())
        if not ok:
            self._status_lbl.configure(text=err, text_color=COLORS["text_primary"])
            if self._install_btn and self._install_btn.winfo_exists():
                self._install_btn.configure(state="disabled")
            return

        writable, werr = can_write_install_dir(norm_dir)
        if not writable:
            self._status_lbl.configure(text=werr, text_color=COLORS["text_primary"])
            if self._install_btn and self._install_btn.winfo_exists():
                self._install_btn.configure(state="disabled")
            return

        free_txt = ""
        try:
            probe = norm_dir
            while probe and not os.path.exists(probe):
                parent = os.path.dirname(probe)
                if parent == probe:
                    break
                probe = parent
            if probe and os.path.exists(probe):
                free_txt = f"Espace disponible : {human_size(shutil.disk_usage(probe).free)}"
        except OSError:
            free_txt = ""

        payload_note = "Prêt pour l'installation locale" if self.payload_zip else "Archive d'installation introuvable (build.bat requis)"
        msg = f"{payload_note}   •   {free_txt}" if free_txt else payload_note
        self._status_lbl.configure(text=msg, text_color=COLORS["text_secondary"])
        if self._install_btn and self._install_btn.winfo_exists():
            self._install_btn.configure(state="normal")

    def _start_install(self) -> None:
        ok, norm_dir, err = validate_install_dir(self.install_dir_var.get())
        if not ok:
            messagebox.showwarning("Emplacement invalide", err)
            return
        if not self.payload_zip or not os.path.isfile(self.payload_zip):
            messagebox.showerror(
                "Archive manquante",
                "L'archive applicative (payload.zip) est absente de cet installateur.\nRecompilez avec build.bat ou téléchargez l'installateur officiel.",
            )
            return

        writable, werr = can_write_install_dir(norm_dir)
        if not writable:
            messagebox.showwarning("Droits insuffisants", werr)
            return

        self._installing = True
        self._step = "progress"
        self._install_error = ""
        self._install_result = None
        self._progress_val = 0.0
        self._progress_text = "Copie des fichiers locaux…"
        self._build_shell()

        desktop = bool(self.desktop_shortcut_var.get())
        start_menu = bool(self.start_menu_shortcut_var.get())
        zip_path = self.payload_zip

        def _worker() -> None:
            def _on_prog(cur: int, tot: int, rel_name: str) -> None:
                self._ui_queue.put(("progress", cur / max(1, tot), os.path.basename(rel_name)))

            try:
                res = install_pcmopping(
                    norm_dir,
                    zip_path,
                    create_desktop_shortcut=desktop,
                    create_start_menu_shortcut=start_menu,
                    progress_cb=_on_prog,
                )
                self._ui_queue.put(("done", res))
            except Exception as exc:
                self._ui_queue.put(("error", str(exc)))

        threading.Thread(target=_worker, daemon=True).start()

    def _render_progress_step(self, body: ctk.CTkFrame) -> None:
        ctk.CTkLabel(
            body,
            text="Installation en cours…",
            font=FONTS["title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(8, 4))
        ctk.CTkLabel(
            body,
            text="Extraction de PCMopping et configuration des raccourcis locaux.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(0, 28))

        card = ctk.CTkFrame(body, **card_kwargs(10))
        card.pack(fill="x")
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=20, pady=24)

        self._pb = ctk.CTkProgressBar(
            inner,
            height=8,
            corner_radius=4,
            progress_color=COLORS["primary"],
            fg_color=COLORS["border"],
        )
        self._pb.pack(fill="x", pady=(0, 12))
        self._pb.set(self._progress_val)

        self._pb_lbl = ctk.CTkLabel(
            inner,
            text=self._progress_text,
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            anchor="w",
        )
        self._pb_lbl.pack(anchor="w")

    def _render_done_step(self, body: ctk.CTkFrame) -> None:
        if self._install_error:
            ctk.CTkLabel(body, text="Installation interrompue", font=FONTS["title"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(4, 6))
            card = ctk.CTkFrame(body, **card_kwargs(10))
            card.pack(fill="x", pady=(6, 18))
            ctk.CTkLabel(
                card,
                text=self._install_error,
                font=FONTS["body"],
                text_color=COLORS["text_secondary"],
                wraplength=600,
                justify="left",
            ).pack(anchor="w", padx=18, pady=16)

            footer = ctk.CTkFrame(body, fg_color="transparent")
            footer.pack(side="bottom", fill="x")
            ctk.CTkButton(footer, text="Fermer", width=120, height=40, corner_radius=8, **secondary_btn_kwargs(), command=self.destroy).pack(side="left")
            ctk.CTkButton(
                footer,
                text="Modifier l'emplacement",
                width=190,
                height=40,
                corner_radius=8,
                font=FONTS["body_bold"],
                **primary_btn_kwargs(),
                command=lambda: self._go_back_config(),
            ).pack(side="right")
            return

        res = self._install_result
        ctk.CTkLabel(
            body,
            text="PCMopping est prêt",
            font=FONTS["title"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", pady=(4, 4))
        ctk.CTkLabel(
            body,
            text="L'application a été installée localement sur votre poste.",
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(0, 16))

        summary = ctk.CTkFrame(body, **card_kwargs(10))
        summary.pack(fill="x", pady=(0, 14))
        si = ctk.CTkFrame(summary, fg_color="transparent")
        si.pack(fill="x", padx=18, pady=14)

        lines = []
        if res is not None:
            lines.append(f"Dossier : {res.install_dir}")
            lines.append(f"Fichiers installés : {res.files_extracted}")
            shortcuts_made = []
            if res.desktop_shortcut_path:
                shortcuts_made.append("Bureau")
            if res.start_menu_shortcut_path:
                shortcuts_made.append("Menu Démarrer")
            lines.append("Raccourcis créés : " + (", ".join(shortcuts_made) if shortcuts_made else "Aucun"))
            if res.warnings:
                lines.append("Notes : " + " ; ".join(res.warnings))

        ctk.CTkLabel(
            si,
            text="\n".join(lines),
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            justify="left",
            wraplength=600,
        ).pack(anchor="w")

        ctk.CTkCheckBox(
            body,
            text="Lancer PCMopping maintenant",
            variable=self.launch_after_var,
            font=FONTS["body_bold"],
            **checkbox_kwargs(),
        ).pack(anchor="w", pady=(4, 0))

        footer = ctk.CTkFrame(body, fg_color="transparent")
        footer.pack(side="bottom", fill="x")
        ctk.CTkButton(
            footer,
            text="Terminer",
            width=170,
            height=40,
            corner_radius=8,
            font=FONTS["body_bold"],
            **primary_btn_kwargs(),
            command=self._finish,
        ).pack(side="right")

    def _go_back_config(self) -> None:
        self._step = "config"
        self._install_error = ""
        self._build_shell()

    def _finish(self) -> None:
        res = self._install_result
        if res is not None and self.launch_after_var.get() and os.path.isfile(res.exe_path):
            try:
                creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0)
                subprocess.Popen(
                    [res.exe_path],
                    cwd=res.install_dir,
                    shell=False,
                    creationflags=creation_flags,
                )
            except OSError as exc:
                messagebox.showwarning("Lancement", f"PCMopping est installé, mais n'a pas pu être lancé automatiquement :\n{exc}")
        self.destroy()

    def _after_poll(self) -> None:
        try:
            while True:
                msg = self._ui_queue.get_nowait()
                kind = msg[0]
                if kind == "progress":
                    _, frac, fname = msg
                    self._progress_val = frac
                    self._progress_text = f"Extraction : {fname}"
                    if self._pb and self._pb.winfo_exists():
                        self._pb.set(frac)
                    if self._pb_lbl and self._pb_lbl.winfo_exists():
                        self._pb_lbl.configure(text=self._progress_text)
                elif kind == "done":
                    self._installing = False
                    self._install_result = msg[1]
                    self._step = "done"
                    self._build_shell()
                elif kind == "error":
                    self._installing = False
                    self._install_error = msg[1]
                    self._step = "done"
                    self._build_shell()
        except queue.Empty:
            pass
        if self.winfo_exists():
            self._poll_after_id = self.after(60, self._after_poll)


class UninstallWizardApp(ctk.CTk):
    """Assistant minimaliste pour désinstaller proprement une installation locale de PCMopping."""

    _WIN_W = 540
    _WIN_H = 350

    def __init__(self, install_dir: str):
        super().__init__()
        self.install_dir = os.path.normpath(os.path.abspath(install_dir))
        self.dpi_scale = 1.0
        try:
            self.dpi_scale = max(1.0, float(self.winfo_fpixels("1i")) / 96.0)
        except Exception:
            self.dpi_scale = 1.0

        set_theme_mode(load_ui_theme(), self.dpi_scale)
        self.title(f"Désinstaller {__app_name__}")
        self.resizable(False, False)
        self.configure(fg_color=COLORS["bg_dark"])
        _center_window(self, self._WIN_W, self._WIN_H)

        ico = _find_window_icon()
        if ico:
            try:
                self.iconbitmap(ico)
            except Exception:
                pass

        self.remove_user_data_var = ctk.BooleanVar(value=False)
        self._done = False
        self._result_msg = ""
        self._root_frame: Optional[ctk.CTkFrame] = None
        self._build_shell()

    def _toggle_theme(self) -> None:
        next_mode = "light" if get_theme_mode() == "dark" else "dark"
        set_theme_mode(next_mode, self.dpi_scale)
        save_ui_theme(next_mode)
        self.configure(fg_color=COLORS["bg_dark"])
        self._build_shell()

    def _build_shell(self) -> None:
        if self._root_frame is not None and self._root_frame.winfo_exists():
            self._root_frame.destroy()

        self._root_frame = ctk.CTkFrame(self, fg_color=COLORS["bg_dark"], corner_radius=0)
        self._root_frame.pack(fill="both", expand=True)

        header = ctk.CTkFrame(self._root_frame, fg_color=COLORS["bg_sidebar"], height=52, corner_radius=0)
        header.pack(fill="x")
        header.pack_propagate(False)
        h_in = ctk.CTkFrame(header, fg_color="transparent")
        h_in.pack(fill="both", expand=True, padx=22)

        ctk.CTkLabel(h_in, text="///", font=("Consolas", 15, "bold"), text_color=COLORS["text_muted"]).pack(side="left", padx=(0, 8))
        ctk.CTkLabel(h_in, text=f"Désinstaller {__app_name__}", font=FONTS["subheading"], text_color=COLORS["text_primary"]).pack(side="left")

        is_dark = get_theme_mode() == "dark"
        ctk.CTkButton(
            h_in,
            text="Mode Jour" if is_dark else "Mode Nuit",
            width=90,
            height=26,
            font=FONTS["tiny"],
            corner_radius=6,
            **secondary_btn_kwargs(),
            command=self._toggle_theme,
        ).pack(side="right", pady=13)
        ctk.CTkFrame(self._root_frame, height=1, fg_color=COLORS["border"]).pack(fill="x")

        body = ctk.CTkFrame(self._root_frame, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=24, pady=18)

        if self._done:
            ctk.CTkLabel(body, text="Désinstallation terminée", font=FONTS["heading"], text_color=COLORS["text_primary"]).pack(anchor="w", pady=(6, 8))
            ctk.CTkLabel(body, text=self._result_msg, font=FONTS["body"], text_color=COLORS["text_secondary"], wraplength=480, justify="left").pack(anchor="w")
            ctk.CTkButton(body, text="Fermer", width=140, height=38, corner_radius=8, font=FONTS["body_bold"], **primary_btn_kwargs(), command=self.destroy).pack(side="bottom", anchor="e")
            return

        card = ctk.CTkFrame(body, **card_kwargs(10))
        card.pack(fill="x", pady=(4, 14))
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=14)

        ctk.CTkLabel(
            inner,
            text=f"Supprimer {__app_name__} et ses raccourcis de :",
            font=FONTS["small_bold"],
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            inner,
            text=self.install_dir,
            font=FONTS["small"],
            text_color=COLORS["text_secondary"],
            wraplength=460,
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        ctk.CTkCheckBox(
            body,
            text="Supprimer aussi mes paramètres, historiques et fichiers en quarantaine",
            variable=self.remove_user_data_var,
            font=FONTS["small"],
            **checkbox_kwargs(),
        ).pack(anchor="w", pady=(2, 0))

        footer = ctk.CTkFrame(body, fg_color="transparent")
        footer.pack(side="bottom", fill="x")
        ctk.CTkButton(footer, text="Annuler", width=120, height=38, corner_radius=8, **secondary_btn_kwargs(), command=self.destroy).pack(side="left")
        ctk.CTkButton(
            footer,
            text="Désinstaller",
            width=160,
            height=38,
            corner_radius=8,
            font=FONTS["body_bold"],
            **primary_btn_kwargs(),
            command=self._run_uninstall,
        ).pack(side="right")

    def _run_uninstall(self) -> None:
        _, msg = uninstall_pcmopping(
            self.install_dir,
            remove_user_data=bool(self.remove_user_data_var.get()),
            schedule_self_delete=True,
        )
        self._done = True
        self._result_msg = msg
        self._build_shell()
