#!/usr/bin/env python3
"""Recette visuelle du démarrage : parmi les images filmées pendant le redémarrage,
exige le menu GRUB habillé puis l'écran Plymouth. Les fichiers et grub.cfg ne
suffisent pas : un thème GRUB invalide ou une console série en dernier font
retomber l'affichage en mode texte.

Usage : check-boot.py DOSSIER_IMAGES [--grub-ref FOND.png --logo-ref LOGO.png]
  sans référence : charte d'origine (bouclier cyan) ;
  avec références : marque blanche (fond GRUB et logo de démarrage du pack).
"""
import argparse
import os
import sys

from PIL import Image, ImageChops, ImageStat

CYAN = (34, 211, 238)


def near(px, ref=CYAN, tol=40):
    return all(abs(a - b) <= tol for a, b in zip(px[:3], ref))


def any_near(im, cx, cy, r=6):
    w, h = im.size
    return any(near(im.getpixel((min(w - 1, max(0, x)), min(h - 1, max(0, y)))))
               for x in range(cx - r, cx + r + 1, 2) for y in range(cy - r, cy + r + 1, 2))


def diff(a, b):
    return sum(ImageStat.Stat(ImageChops.difference(a, b)).mean) / 3


def grub_like(im, ref):
    """Left part of the screen (logo, name) close to the reference background."""
    if ref is None:
        w, h = im.size
        return any_near(im, int(w * 0.136), int(h * 0.386)) and not near(im.getpixel((w // 2, h // 2)), tol=60)
    # logo and name area of the background (GRUB stretches it to the screen)
    r = ref.resize(im.size)
    w, h = im.size
    box = (int(w * 0.073), int(h * 0.278), int(w * 0.396), int(h * 0.667))
    return diff(im.crop(box), r.crop(box)) < 12


def logo_like(im, ref):
    w, h = im.size
    if ref is None:
        return any_near(im, w // 2, int(h * 0.40))
    s = min(1.6, max(0.55, h / 1080))
    lw, lh = int(ref.size[0] * s), int(ref.size[1] * s)
    x0, y0 = w // 2 - lw // 2, int(h * 0.40) - lh // 2
    crop = im.crop((x0, y0, x0 + lw, y0 + lh)).convert("RGB").resize((64, 64))
    logo = ref.resize((64, 64))
    mask = logo.getchannel("A").point(lambda a: 255 if a > 200 else 0)
    bg = Image.new("RGB", (64, 64))
    return diff(Image.composite(crop, bg, mask), Image.composite(logo.convert("RGB"), bg, mask)) < 18


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--grub-ref")
    ap.add_argument("--logo-ref")
    a = ap.parse_args()
    gref = Image.open(a.grub_ref).convert("RGB") if a.grub_ref else None
    lref = Image.open(a.logo_ref).convert("RGBA") if a.logo_ref else None
    grub = ply = None
    for name in sorted(os.listdir(a.folder)):
        if not name.endswith(".png"):
            continue
        im = Image.open(os.path.join(a.folder, name)).convert("RGB")
        if im.size[0] < 800:
            continue
        if grub is None and grub_like(im, gref):
            grub = name
        elif grub is not None and logo_like(im, lref):
            ply = name
            break
    print(f"menu GRUB habillé : {grub or 'ABSENT'}")
    print(f"écran Plymouth    : {ply or 'ABSENT'}")
    return 0 if grub and ply else 1


if __name__ == "__main__":
    sys.exit(main())
