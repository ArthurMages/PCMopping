"""
Générateur d'icône Windows multi-résolution (assets/icon.ico) pour PCMopping.
"""

import os
from PIL import Image, ImageDraw


def build_icon(output_path: str) -> None:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Fond circulaire bleu foncé / accent dégradé
    draw.rounded_rectangle([12, 12, 244, 244], radius=56, fill="#15202B", outline="#1D9BF0", width=10)

    # Disque / halo central
    draw.ellipse([48, 44, 208, 204], fill="#192734", outline="#1D9BF0", width=6)

    # Motif balai / éclair de nettoyage géométrique net
    # Manche diagonal
    draw.line([(168, 60), (112, 134)], fill="#8ECDF8", width=16)
    draw.ellipse([160, 52, 176, 68], fill="#8ECDF8")

    # Vague / tête du balai
    draw.polygon([(94, 122), (132, 148), (110, 196), (62, 166)], fill="#1D9BF0")
    draw.polygon([(88, 132), (124, 156), (105, 192), (66, 166)], fill="#00BA7C")

    # Étincelles
    for sx, sy, r, col in [(74, 86, 8, "#FFD400"), (182, 148, 9, "#00E699"), (156, 186, 6, "#8ECDF8")]:
        draw.ellipse([sx - r, sy - r, sx + r, sy + r], fill=col)

    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    img.save(output_path, format="ICO", sizes=sizes)


if __name__ == "__main__":
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "icon.ico")
    build_icon(out)
    print(f"Icon generated: {out}")
