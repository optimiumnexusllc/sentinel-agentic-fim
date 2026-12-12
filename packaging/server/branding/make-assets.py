#!/usr/bin/env python3
# SENTINEL-AGENTIC-FIM — génère les ressources graphiques de l'habillage du
# système (fond du menu GRUB, écran de démarrage Plymouth). Résultat versionné
# dans packaging/server/branding/ ; à relancer après un changement de charte.
#   python3 packaging/server/branding/make-assets.py
# Dépendances (poste de construction seulement) : Pillow, cairosvg, grub-mkfont,
# polices DejaVu Sans.
import io
import os
import subprocess
import sys

import cairosvg
from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
GRUB = os.path.join(HERE, "grub")
PLY = os.path.join(HERE, "plymouth")
os.makedirs(GRUB, exist_ok=True)
os.makedirs(PLY, exist_ok=True)

CYAN, VIOLET = (34, 211, 238), (167, 139, 250)
BG0, BG1 = (5, 8, 15), (11, 18, 34)
FONTS = "/usr/share/fonts/truetype/dejavu/"
SANS, BOLD = FONTS + "DejaVuSans.ttf", FONTS + "DejaVuSans-Bold.ttf"

SHIELD = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
<stop offset="0" stop-color="#22d3ee"/><stop offset="1" stop-color="#a78bfa"/></linearGradient></defs>
<path d="M32 3 56 13v18c0 15-10 25-24 30C18 56 8 46 8 31V13z" fill="#060a14" stroke="url(#g)" stroke-width="3.2"/>
<circle cx="32" cy="31" r="9" fill="none" stroke="url(#g)" stroke-width="3.2"/><circle cx="32" cy="31" r="3" fill="#22d3ee"/></svg>"""


def shield(size):
    png = cairosvg.svg2png(bytestring=SHIELD.encode(), output_width=size, output_height=size)
    return Image.open(io.BytesIO(png)).convert("RGBA")


def gradient_text(text, font, colors=(CYAN, VIOLET), spacing=0):
    """Text filled with a horizontal gradient, letter-spaced."""
    w = sum(font.getbbox(c)[2] for c in text) + spacing * (len(text) - 1) + 4
    h = font.getbbox("ÉgSÀ")[3] + 8
    mask = Image.new("L", (w, h), 0)
    d = ImageDraw.Draw(mask)
    x = 0
    for c in text:
        d.text((x, 0), c, font=font, fill=255)
        x += font.getbbox(c)[2] + spacing
    grad = Image.new("RGBA", (w, h))
    for i in range(w):
        t = i / max(w - 1, 1)
        col = tuple(int(colors[0][k] + (colors[1][k] - colors[0][k]) * t) for k in range(3))
        ImageDraw.Draw(grad).line([(i, 0), (i, h)], fill=col + (255,))
    grad.putalpha(mask)
    return grad


def spaced(draw, xy, text, font, fill, spacing):
    x, y = xy
    for c in text:
        draw.text((x, y), c, font=font, fill=fill)
        x += font.getbbox(c)[2] + spacing


def background(w, h):
    img = Image.new("RGB", (w, h), BG0)
    px = ImageDraw.Draw(img)
    for y in range(h):  # vertical gradient
        t = y / (h - 1)
        px.line([(0, y), (w, y)], fill=tuple(int(BG1[k] + (BG0[k] - BG1[k]) * t) for k in range(3)))
    glow = Image.new("RGB", (w, h), (0, 0, 0))
    g = ImageDraw.Draw(glow)
    g.ellipse([int(-0.15 * w), int(-0.35 * h), int(0.55 * w), int(0.55 * h)], fill=(10, 60, 80))
    g.ellipse([int(0.55 * w), int(0.55 * h), int(1.3 * w), int(1.4 * h)], fill=(45, 30, 85))
    glow = glow.filter(ImageFilter.GaussianBlur(w // 9))
    img = ImageChops.add(img, glow)
    grid = ImageDraw.Draw(img, "RGBA")
    step = max(w // 32, 40)
    for x in range(0, w, step):
        grid.line([(x, 0), (x, h)], fill=(120, 160, 220, 10))
    for y in range(0, h, step):
        grid.line([(0, y), (w, y)], fill=(120, 160, 220, 10))
    return img


def grub_background(w=1920, h=1080, neutral=False):
    img = background(w, h).convert("RGBA")
    d = ImageDraw.Draw(img, "RGBA")
    if neutral:
        # white label without boot images of its own: no product name or logo
        # (GRUB writes the brand's name with the theme's labels)
        menu_panel(d, w, h)
        return img.convert("RGB")
    s = shield(int(h * 0.2))
    lx, ly = int(w * 0.08), int(h * 0.29)
    img.alpha_composite(s, (lx, ly))
    f1 = ImageFont.truetype(BOLD, int(h * 0.062))
    spaced(d, (lx, ly + s.height + int(h * 0.035)), "SENTINEL", f1, (236, 242, 255, 255), int(h * 0.012))
    sub = gradient_text("AGENTIC · FIM", ImageFont.truetype(BOLD, int(h * 0.03)), spacing=int(h * 0.008))
    img.alpha_composite(sub, (lx + 4, ly + s.height + int(h * 0.12)))
    f3 = ImageFont.truetype(SANS, int(h * 0.019))
    d.text((lx + 2, ly + s.height + int(h * 0.18)), "Surveillance d'intégrité des fichiers", font=f3, fill=(150, 165, 195, 255))
    d.text((lx + 2, ly + s.height + int(h * 0.21)), "Appliance de sécurité · Optimium Nexus", font=f3, fill=(110, 125, 155, 255))
    menu_panel(d, w, h)
    f5 = ImageFont.truetype(SANS, int(h * 0.015))
    foot = "Démarrage contrôlé  ·  PCI DSS 4.0.1  ·  DORA  ·  ISO 27001  ·  SWIFT CSP"
    d.text((int(w * 0.08), int(h * 0.93)), foot, font=f5, fill=(95, 110, 140, 255))
    return img.convert("RGB")


def menu_panel(d, w, h):
    # menu panel (the GRUB boot_menu is drawn on top of it, see theme.txt)
    px0, py0, px1, py1 = int(w * 0.47), int(h * 0.25), int(w * 0.92), int(h * 0.73)
    d.rounded_rectangle([px0, py0, px1, py1], radius=int(h * 0.018), fill=(8, 13, 26, 215), outline=(60, 90, 140, 140), width=2)
    d.rounded_rectangle([px0, py0, px1, py0 + 4], radius=2, fill=CYAN + (200,))
    f4 = ImageFont.truetype(BOLD, int(h * 0.017))
    spaced(d, (px0 + int(w * 0.018), py0 + int(h * 0.028)), "DÉMARRAGE DU SYSTÈME", f4, (150, 200, 230, 255), 3)


def plymouth_assets():
    shield(220).save(os.path.join(PLY, "logo.png"))
    f1 = ImageFont.truetype(BOLD, 46)
    word = Image.new("RGBA", (520, 120), (0, 0, 0, 0))
    d = ImageDraw.Draw(word)
    spaced(d, (6, 0), "SENTINEL", f1, (236, 242, 255, 255), 9)
    sub = gradient_text("AGENTIC · FIM", ImageFont.truetype(BOLD, 22), spacing=6)
    word.alpha_composite(sub, (10, 70))
    word.crop(word.getbbox()).save(os.path.join(PLY, "wordmark.png"))
    # progress track and bar
    track = Image.new("RGBA", (420, 6), (0, 0, 0, 0))
    ImageDraw.Draw(track).rounded_rectangle([0, 0, 419, 5], radius=3, fill=(40, 55, 85, 255))
    track.save(os.path.join(PLY, "progress_box.png"))
    bar = Image.new("RGBA", (420, 6))
    for i in range(420):
        t = i / 419
        ImageDraw.Draw(bar).line([(i, 0), (i, 5)], fill=tuple(int(CYAN[k] + (VIOLET[k] - CYAN[k]) * t) for k in range(3)) + (255,))
    m = Image.new("L", (420, 6), 0)
    ImageDraw.Draw(m).rounded_rectangle([0, 0, 419, 5], radius=3, fill=255)
    bar.putalpha(m)
    bar.save(os.path.join(PLY, "progress_bar.png"))
    # password dialog (encrypted disks)
    box = Image.new("RGBA", (520, 150), (0, 0, 0, 0))
    ImageDraw.Draw(box).rounded_rectangle([0, 0, 519, 149], radius=14, fill=(10, 16, 30, 235), outline=(70, 110, 170, 200), width=2)
    box.save(os.path.join(PLY, "box.png"))
    entry = Image.new("RGBA", (420, 40), (0, 0, 0, 0))
    ImageDraw.Draw(entry).rounded_rectangle([0, 0, 419, 39], radius=8, fill=(4, 7, 14, 255), outline=CYAN + (180,), width=2)
    entry.save(os.path.join(PLY, "entry.png"))
    bullet = Image.new("RGBA", (12, 12), (0, 0, 0, 0))
    ImageDraw.Draw(bullet).ellipse([1, 1, 10, 10], fill=CYAN + (255,))
    bullet.save(os.path.join(PLY, "bullet.png"))
    shield(36).save(os.path.join(PLY, "lock.png"))


def grub_fonts():
    for name, src, size in (("dejavu_14", SANS, 14), ("dejavu_18", SANS, 18), ("dejavu_bold_18", BOLD, 18), ("dejavu_24", SANS, 24)):
        # Latin, Latin-1, Latin Extended-A, punctuation, arrows, box drawing
        subprocess.run(["grub-mkfont", "-s", str(size), "-r", "0x20-0x7E,0xA0-0x17F,0x2000-0x206F,0x2190-0x21FF,0x2500-0x259F",
                        "-o", os.path.join(GRUB, name + ".pf2"), src], check=True)


if __name__ == "__main__":
    grub_background(neutral=True).save(os.path.join(GRUB, "background-neutral.png"), optimize=False)
    Image.new("RGBA", (1, 1), (0, 0, 0, 0)).save(os.path.join(PLY, "blank.png"))
    if "--neutral-only" in sys.argv:
        sys.exit(0)
    grub_background().save(os.path.join(GRUB, "background.png"), optimize=False)
    grub_background(1024, 768).save(os.path.join(GRUB, "background-1024.png"), optimize=False)
    plymouth_assets()
    grub_fonts()
    print("ressources générées dans", HERE, file=sys.stderr)
