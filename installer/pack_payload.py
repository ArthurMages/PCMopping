"""
Outil de packaging pur Python pour PCMopping :
Compresse le build applicatif (`dist/app/PCMopping`) vers `build/payload.zip`.
"""

import os
import sys
import zipfile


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
    if "--version" in sys.argv[1:]:
        import pcmopping

        print(pcmopping.__version__)
        sys.exit(0)
    src = sys.argv[1] if len(sys.argv) > 1 else os.path.join(repo, "dist", "app", "PCMopping")
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(repo, "build", "payload.zip")
    total = pack_payload(src, out)
    size_mb = os.path.getsize(out) / (1024 * 1024)
    print(f"payload.zip généré ({total} fichiers, {size_mb:.2f} Mo) -> {out}")
