"""
Générateur d'icône Windows multi-résolution (assets/icon.ico) pour PCMopping.
Design minimaliste monochrome (Noir / Blanc / Gris).
"""

import os

from PIL import Image, ImageDraw


def build_icon(output_path: str, png_output_path: str | None = None) -> None:
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    size = 256
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Fond noir/obsidian minimaliste avec bordure gris zinc
    draw.rounded_rectangle([12, 12, 244, 244], radius=56, fill="#09090B", outline="#3F3F46", width=8)
    # Anneau intérieur discret
    draw.rounded_rectangle([30, 30, 226, 226], radius=42, fill="#111113", outline="#27272A", width=3)

    # Manche géométrique incliné (blanc pur)
    draw.line([(176, 56), (114, 134)], fill="#FAFAFA", width=16)
    draw.ellipse([168, 48, 186, 66], fill="#FFFFFF")

    # Tête horizontale minimaliste
    draw.rounded_rectangle([66, 126, 148, 150], radius=7, fill="#FFFFFF")

    # Franges géométriques en dégradé monochrome (blanc -> gris clair -> gris moyen)
    shades = ["#FFFFFF", "#E4E4E7", "#D4D4D8", "#A1A1AA", "#71717A"]
    for idx, x in enumerate(range(68, 140, 15)):
        col = shades[idx % len(shades)]
        draw.rounded_rectangle([x, 146, x + 10, 198], radius=5, fill=col)

    # Points géométriques sobres
    for sx, sy, r, col in [
        (74, 82, 7, "#FAFAFA"),
        (188, 148, 8, "#D4D4D8"),
        (166, 186, 5, "#A1A1AA"),
    ]:
        draw.ellipse([sx - r, sy - r, sx + r, sy + r], fill=col)

    sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    img.save(output_path, format="ICO", sizes=sizes)
    if png_output_path:
        os.makedirs(os.path.dirname(png_output_path), exist_ok=True)
        img.save(png_output_path, format="PNG")


if __name__ == "__main__":
    assets_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
    out = os.path.join(assets_dir, "icon.ico")
    png_out = os.path.join(assets_dir, "icon.png")
    build_icon(out, png_out)
    print(f"Icon generated: {out} and {png_out}")
