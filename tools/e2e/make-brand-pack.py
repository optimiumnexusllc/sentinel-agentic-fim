#!/usr/bin/env python3
"""Pack de marque de recette (saf-brand-pack/1, non signé) : une marque « VIGIE »
avec logo SVG, fond GRUB, logo et nom de l'écran de démarrage, comme ceux que
la console dessine. Sert à vérifier l'import en ligne de commande, l'activation
et leur effet sur la console et sur le système de l'appliance.

Usage : make-brand-pack.py SORTIE.json [DOSSIER_IMAGES]
"""
import base64
import hashlib
import io
import json
import os
import sys
from datetime import datetime, timezone

from PIL import Image, ImageDraw, ImageFont

PRI, SEC = (37, 99, 235), (14, 165, 233)
LOGO_SVG = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><path d="M50 4 92 28v44L50 96 8 72V28z" fill="#2563eb"/><path d="M30 66 50 30l20 36z" fill="none" stroke="#fff" stroke-width="7"/></svg>'


def font(size, bold=True):
    for p in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",):
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def hexagon(d, cx, cy, r, fill):
    d.polygon([(cx, cy - r), (cx + r * 0.87, cy - r / 2), (cx + r * 0.87, cy + r / 2), (cx, cy + r), (cx - r * 0.87, cy + r / 2), (cx - r * 0.87, cy - r / 2)], fill=fill)


def grub_bg():
    img = Image.new("RGB", (1920, 1080), (6, 12, 28))
    d = ImageDraw.Draw(img)
    for y in range(1080):
        t = y / 1079
        d.line([(0, y), (1920, y)], fill=(int(10 + 20 * (1 - t)), int(20 + 40 * (1 - t)), int(50 + 70 * (1 - t))))
    hexagon(d, 261, 417, 110, PRI)          # same place as the default shield
    d.text((152, 560), "V I G I E", font=font(70), fill=(238, 243, 255))
    d.text((156, 650), "INTÉGRITÉ · SOC", font=font(34), fill=SEC)
    d.rounded_rectangle([902, 272, 1766, 788], radius=18, fill=(5, 8, 15), outline=(60, 90, 140), width=2)
    return img


def boot_logo():
    img = Image.new("RGBA", (220, 220), (0, 0, 0, 0))
    hexagon(ImageDraw.Draw(img), 110, 110, 104, PRI + (255,))
    return img


def wordmark():
    img = Image.new("RGBA", (420, 120), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.text((20, 0), "V I G I E", font=font(60), fill=(238, 243, 255, 255))
    d.text((40, 80), "INTÉGRITÉ · SOC", font=font(26), fill=SEC + (255,))
    return img


def png(img):
    b = io.BytesIO()
    img.save(b, "PNG")
    return b.getvalue()


def main(out, imgdir=None):
    files = {"logo": (LOGO_SVG, "svg"), "grub_bg": (png(grub_bg()), "png"), "boot_logo": (png(boot_logo()), "png"), "boot_wordmark": (png(wordmark()), "png")}
    assets, refs = {}, {}
    for kind, (data, ext) in files.items():
        name = hashlib.sha256(data).hexdigest() + "." + ext
        assets[name] = base64.b64encode(data).decode()
        refs[kind] = name
        if imgdir:
            os.makedirs(imgdir, exist_ok=True)
            open(os.path.join(imgdir, kind + "." + ext), "wb").write(data)
    brand = {
        "name": "VIGIE Banque A", "short": "VIGIE", "suffix": "INTÉGRITÉ · SOC", "vendor": "Banque A — Direction de la sécurité",
        "tagline": "Surveillance de l'intégrité du système d'information.", "support_url": "https://intranet.banque-a.example/soc",
        "support_mail": "soc@banque-a.example", "agent_name": "sentinel-fim-agent", "default_org": "Banque A",
        "primary": "#2563eb", "secondary": "#0ea5e9", "danger": "#dc2626", "success": "#16a34a", "warning": "#d97706", "info": "#0284c7",
        "theme": "light", "font": "humanist", "classification": "C2 — Diffusion restreinte", "nav_labels": {"alertes": "Incidents"},
        "login_layout": "split", "login_notice": "Accès réservé aux personnes habilitées de Banque A.", "login_notice_ack": True,
        "os_welcome": "Appliance d'intégrité — Banque A", "prompt_label": "VIGIE",
        "os_notice": "ACCÈS RÉSERVÉ — Banque A : toute connexion est journalisée ; l'accès non autorisé est puni par la loi.",
        "assets": refs,
    }
    pack = {"format": "saf-brand-pack/1", "exported_at": datetime.now(timezone.utc).isoformat(), "exported_by": "recette",
            "server_key_fp": "", "profile": {"id": "banque-a", "label": "Banque A (recette)", "brand": brand, "hosts": ["vigie.banque-a.example"]},
            "assets": assets}
    json.dump(pack, open(out, "w"), ensure_ascii=False)
    print(f"pack {out} : {len(assets)} élément(s)")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
