#!/usr/bin/env python3
"""Recette de l'appliance : pilote l'écran d'une VM QEMU par son moniteur (HMP).

  qmon.py SOCKET shot FICHIER.png        capture de l'écran (VGA)
  qmon.py SOCKET type "texte"            frappe au clavier (puis Entrée avec --enter)
  qmon.py SOCKET film DOSSIER SECONDES   captures en continu (2 par seconde), images
                                         identiques consécutives éliminées
Sans dépendance : conversion PPM → PNG en Python pur (zlib).
"""
import os
import socket
import struct
import sys
import time
import zlib

KEYS = {" ": "spc", "\n": "ret", "-": "minus", "=": "equal", ".": "dot", ",": "comma", "/": "slash", ";": "semicolon",
        "'": "apostrophe", "\\": "backslash", "[": "bracket_left", "]": "bracket_right", "`": "grave_accent"}
SHIFTED = {"!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8", "(": "9", ")": "0", "_": "minus",
           "+": "equal", ":": "semicolon", '"': "apostrophe", "<": "comma", ">": "dot", "?": "slash", "|": "backslash", "~": "grave_accent"}


def hmp(sock_path, cmd):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.settimeout(10)
    buf = b""
    while b"(qemu)" not in buf:
        buf += s.recv(4096)
    s.sendall(cmd.encode() + b"\n")
    buf = b""
    try:
        while buf.count(b"(qemu)") < 1:
            buf += s.recv(65536)
    except socket.timeout:
        pass
    s.close()
    return buf.decode(errors="replace")


def ppm_to_png(src, dst):
    with open(src, "rb") as f:
        data = f.read()
    # header: P6 <w> <h> <max>
    parts, pos = [], 0
    while len(parts) < 4:
        while data[pos:pos + 1].isspace():
            pos += 1
        if data[pos:pos + 1] == b"#":
            pos = data.index(b"\n", pos) + 1
            continue
        end = pos
        while not data[end:end + 1].isspace():
            end += 1
        parts.append(data[pos:end])
        pos = end
    pos += 1
    w, h = int(parts[1]), int(parts[2])
    pix = data[pos:pos + w * h * 3]
    raw = b"".join(b"\x00" + pix[y * w * 3:(y + 1) * w * 3] for y in range(h))

    def chunk(t, b):
        return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")
    with open(dst, "wb") as f:
        f.write(png)
    return w, h, pix


def signature(pix):
    # coarse fingerprint: average of 1/4096 of the pixels
    step = max(len(pix) // 3 // 4096, 1) * 3
    return bytes(pix[i] // 16 for i in range(0, len(pix), step))


def shot(sock_path, dst):
    tmp = dst + ".ppm"
    hmp(sock_path, f"screendump {tmp}")
    for _ in range(20):
        if os.path.exists(tmp) and os.path.getsize(tmp) > 100:
            break
        time.sleep(0.05)
    r = ppm_to_png(tmp, dst)
    os.remove(tmp)
    return r


def type_text(sock_path, text, enter=False):
    for ch in text:
        if ch.isalnum() and ch.isascii():
            k = ("shift-" + ch.lower()) if ch.isupper() else ch
        elif ch in KEYS:
            k = KEYS[ch]
        elif ch in SHIFTED:
            k = "shift-" + SHIFTED[ch]
        else:
            continue
        hmp(sock_path, f"sendkey {k}")
        time.sleep(0.04)
    if enter:
        hmp(sock_path, "sendkey ret")


def film(sock_path, folder, seconds):
    os.makedirs(folder, exist_ok=True)
    last, n, end = None, 0, time.time() + float(seconds)
    while time.time() < end:
        dst = os.path.join(folder, f"f{n:04d}.png")
        try:
            _, _, pix = shot(sock_path, dst)
            sig = signature(pix)
            if sig == last:
                os.remove(dst)
            else:
                last = sig
                n += 1
        except (OSError, ValueError, IndexError):
            pass
        time.sleep(0.5)
    print(f"{n} image(s) distincte(s) dans {folder}")


if __name__ == "__main__":
    sock, cmd = sys.argv[1], sys.argv[2]
    if cmd == "shot":
        shot(sock, sys.argv[3])
    elif cmd == "type":
        type_text(sock, sys.argv[3], enter="--enter" in sys.argv)
    elif cmd == "film":
        film(sock, sys.argv[3], sys.argv[4])
    elif cmd == "raw":
        print(hmp(sock, sys.argv[3]))
