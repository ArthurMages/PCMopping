"""
Outil de packaging pur Python pour PCMopping :
Compresse le build applicatif (`dist/app/PCMopping`) vers `build/payload.zip`,
vérifie l'intégrité des sources stdlib Python (`--check-env`) et l'archive PYZ (`--verify-exe`).
"""

import importlib.util
import os
import sys
import zipfile


def check_python_env() -> bool:
    """Vérifie que les modules stdlib requis ont des fichiers sources .py valides compilables."""
    required_mods = ("typing", "json", "ctypes", "tkinter", "zipfile", "shutil", "subprocess", "threading")
    for mod in required_mods:
        spec = importlib.util.find_spec(mod)
        if spec is None or not spec.origin or not os.path.isfile(spec.origin):
            print(f"[check-env] Module stdlib introuvable : {mod}", file=sys.stderr)
            return False
        if spec.origin.endswith(".py"):
            try:
                with open(spec.origin, "rb") as fh:
                    raw = fh.read()
                compile(raw, spec.origin, "exec")
            except (OSError, SyntaxError, ValueError) as exc:
                print(f"[check-env] Source corrompue ou illisible ({spec.origin}) : {exc}", file=sys.stderr)
                return False
    return True


def verify_built_exe(exe_path: str, required_modules: tuple[str, ...] = ("typing", "json", "pcmopping")) -> bool:
    """Vérifie qu'un exécutable PyInstaller embarque bien la stdlib et `pcmopping` dans PYZ."""
    from PyInstaller.archive.readers import CArchiveReader

    if not os.path.isfile(exe_path):
        print(f"[verify-exe] Exécutable introuvable : {exe_path}", file=sys.stderr)
        return False
    reader = CArchiveReader(exe_path)
    pyz = reader.open_embedded_archive("PYZ.pyz")
    toc = set(pyz.toc.keys())
    missing = [name for name in required_modules if name not in toc]
    if missing:
        print(f"[verify-exe] Modules manquants dans {os.path.basename(exe_path)} : {missing}", file=sys.stderr)
        return False
    return True


def pack_payload(src_dir: str, dest_zip: str) -> int:
    src_abs = os.path.abspath(src_dir)
    if not os.path.isdir(src_abs):
        raise FileNotFoundError(f"Dossier source introuvable : {src_abs}")

    os.makedirs(os.path.dirname(os.path.abspath(dest_zip)), exist_ok=True)
    count = 0
    with zipfile.ZipFile(dest_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for root, _, files in os.walk(src_abs):
            files.sort()
            for fn in files:
                full = os.path.join(root, fn)
                rel = os.path.relpath(full, src_abs).replace(os.sep, "/")
                zf.write(full, arcname=rel)
                count += 1
    return count


if __name__ == "__main__":
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if repo not in sys.path:
        sys.path.insert(0, repo)
    args = sys.argv[1:]
    if "--version" in args:
        import pcmopping

        print(pcmopping.__version__)
        sys.exit(0)
    if "--check-env" in args:
        sys.exit(0 if check_python_env() else 1)
    if len(args) >= 2 and args[0] == "--verify-exe":
        sys.exit(0 if verify_built_exe(args[1]) else 1)
    src = args[0] if len(args) > 0 else os.path.join(repo, "dist", "app", "PCMopping")
    out = args[1] if len(args) > 1 else os.path.join(repo, "build", "payload.zip")
    total = pack_payload(src, out)
    size_mb = os.path.getsize(out) / (1024 * 1024)
    print(f"payload.zip généré ({total} fichiers, {size_mb:.2f} Mo) -> {out}")
