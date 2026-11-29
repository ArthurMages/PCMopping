"""
PCMopping - Suite professionnelle de nettoyage & revue de fichiers Windows
Point d'entrée GUI et mode CLI planifié (--auto-clean).
"""

import argparse
import ctypes
import os
import sys
from typing import TYPE_CHECKING, List, Optional

if TYPE_CHECKING:
    from pcmopping.core.config import AppConfig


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


def _run_auto_clean(
    config: Optional["AppConfig"] = None,
    mode: str = "quick",
    custom_paths: Optional[List[str]] = None,
) -> int:
    """Mode silencieux pour le Planificateur de tâches Windows (nettoie uniquement les items sans risque)."""
    from pcmopping.core.audit import AuditRecordAfterOperationError
    from pcmopping.core.cleanup import clean_detected_item, protect_last_copies
    from pcmopping.core.config import DEFAULT_ENABLED_CATEGORIES, AppConfig
    from pcmopping.core.enterprise_policy import PolicyConfigurationError, load_managed_policy
    from pcmopping.core.scanner import Scanner, human_size

    cfg = config or AppConfig.load()
    try:
        policy = load_managed_policy(set(DEFAULT_ENABLED_CATEGORIES))
    except PolicyConfigurationError as exc:
        print(f"PCMopping Auto-Clean: paramètres système invalides ou inaccessibles : {exc}", file=sys.stderr)
        return 2
    cfg.set_managed_policy(policy)
    if policy.disable_auto_clean:
        print("PCMopping Auto-Clean: nettoyage automatique désactivé sur ce poste.", file=sys.stderr)
        return 2

    sc = Scanner()
    sc.start_scan(mode=mode, custom_paths=custom_paths, config=cfg)
    if sc._thread:
        sc._thread.join()

    safe_items, _kept = protect_last_copies(
        [it for it in sc.results if it.risk == "low" and it.selected and not it.is_dir]
    )
    deleted = 0
    freed = 0
    errors = 0

    try:
        from send2trash import send2trash
    except ImportError:
        send2trash = None

    cleanup_mode = (
        "quarantine"
        if policy.require_quarantine or policy.disable_permanent_delete
        else "trash"
        if cfg.use_trash and send2trash is not None
        else "permanent"
    )
    try:
        policy.check_deletion_mode(cleanup_mode)
    except PolicyConfigurationError as exc:
        print(f"PCMopping Auto-Clean: {exc}", file=sys.stderr)
        return 2

    for it in safe_items:
        try:
            result = clean_detected_item(
                it,
                cleanup_mode,
                policy,
                retention_days=policy.quarantine_retention_days or cfg.quarantine_retention_days,
                send_to_trash=send2trash,
            )
            deleted += 1
            freed += result.bytes_freed
        except AuditRecordAfterOperationError as exc:
            deleted += 1
            if isinstance(exc.operation_result, int):
                freed += max(0, exc.operation_result)
            errors += 1
            print(f"PCMopping Auto-Clean: action réalisée, audit incomplet pour {it.path}: {exc}", file=sys.stderr)
        except (OSError, RuntimeError, ValueError) as exc:
            errors += 1
            print(f"PCMopping Auto-Clean: impossible de traiter {it.path}: {exc}", file=sys.stderr)

    cfg.add_history_entry(
        "Auto-Clean Planifié",
        deleted,
        freed,
        errors,
        {"quarantine": "Quarantaine", "trash": "Corbeille", "permanent": "Définitif"}[cleanup_mode],
    )
    print(f"PCMopping Auto-Clean: {deleted} éléments traités ({human_size(freed)} libérés), {errors} erreurs.")
    return 1 if errors else 0


def _run_uninstall(silent: bool = False) -> int:
    install_dir = (
        os.path.dirname(os.path.abspath(sys.executable))
        if getattr(sys, "frozen", False)
        else os.path.dirname(os.path.abspath(__file__))
    )
    if silent:
        from pcmopping.core.installer_ops import uninstall_pcmopping

        ok, msg = uninstall_pcmopping(install_dir, remove_user_data=False, schedule_self_delete=True)
        print(msg, file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    from pcmopping.ui.setup_wizard import UninstallWizardApp

    app = UninstallWizardApp(install_dir)
    app.mainloop()
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="PCMopping - Suite de nettoyage Windows")
    parser.add_argument("--auto-clean", action="store_true", help="Exécute un nettoyage rapide silencieux")
    parser.add_argument("--path", action="append", help="Dossier cible optionnel pour --auto-clean")
    parser.add_argument("--uninstall", action="store_true", help="Désinstalle PCMopping de ce poste")
    parser.add_argument("--silent", action="store_true", help="Mode silencieux (avec --uninstall)")
    args, _ = parser.parse_known_args()

    if not getattr(sys, "frozen", False):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        if base_dir not in sys.path:
            sys.path.insert(0, base_dir)

    _ensure_stdio()
    _enable_dpi_awareness()

    if args.uninstall:
        sys.exit(_run_uninstall(silent=args.silent))

    if args.auto_clean:
        if args.path:
            sys.exit(_run_auto_clean(mode="custom", custom_paths=args.path))
        sys.exit(_run_auto_clean())

    from pcmopping.ui.app import PCMoppingApp

    app = PCMoppingApp()
    app.mainloop()


if __name__ == "__main__":
    main()
