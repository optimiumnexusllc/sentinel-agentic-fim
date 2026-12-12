#!/usr/bin/env python3
"""Recette visuelle du démarrage : parmi les images filmées pendant le redémarrage,
exige le menu GRUB habillé (bouclier du fond d'écran) puis l'écran Plymouth
(bouclier centré). Les fichiers et grub.cfg ne suffisent pas : un thème GRUB invalide
ou une console série en dernier font retomber l'affichage en mode texte.

Usage : check-boot.py DOSSIER_IMAGES
"""
import os
import sys

from PIL import Image

CYAN = (34, 211, 238)


def near(px, ref=CYAN, tol=40):
    return all(abs(a - b) <= tol for a, b in zip(px[:3], ref))


def any_near(im, cx, cy, r=6):
    w, h = im.size
    return any(near(im.getpixel((min(w - 1, max(0, x)), min(h - 1, max(0, y)))))
               for x in range(cx - r, cx + r + 1, 2) for y in range(cy - r, cy + r + 1, 2))


def main(folder):
    grub = ply = None
    for name in sorted(os.listdir(folder)):
        if not name.endswith(".png"):
            continue
        im = Image.open(os.path.join(folder, name)).convert("RGB")
        w, h = im.size
        if w < 800:
            continue
        # GRUB : fond 1920x1080 étiré, bouclier à (13,6 % ; 38,6 %)
        if grub is None and any_near(im, int(w * 0.136), int(h * 0.386)) and not near(im.getpixel((w // 2, h // 2)), tol=60):
            grub = name
        # Plymouth : bouclier centré à 40 % de la hauteur, après le menu
        elif grub is not None and any_near(im, w // 2, int(h * 0.40)):
            ply = name
            break
    print(f"menu GRUB habillé : {grub or 'ABSENT'}")
    print(f"écran Plymouth    : {ply or 'ABSENT'}")
    return 0 if grub and ply else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
