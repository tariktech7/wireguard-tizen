#!/usr/bin/env python3
"""
Packt tizen-web/ sauber in dist/WireGuardTV.wgt (unsigniert, POSIX-Pfade).
Das Signieren (inkl. Partner-Zertifikat für <tizen:service>) und Sideloading
übernimmt Apps2Samsung (oder tizen package / sdb).
"""
import os
import sys
import zipfile
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "tizen-web")
OUT_DIR = os.path.join(ROOT, "dist")
OUT_FILE = os.path.join(OUT_DIR, "WireGuardTV.wgt")

EXCLUDE_NAMES = {"profiles.json", "wg-profiles.json", ".DS_Store", "Thumbs.db"}
EXCLUDE_EXTS = {".conf", ".key", ".p12", ".pwd", ".wgt", ".tpk"}


def main():
    config_path = os.path.join(SRC_DIR, "config.xml")
    if not os.path.exists(config_path):
        print("FEHLER: config.xml fehlt in", SRC_DIR, file=sys.stderr)
        sys.exit(1)

    ET.parse(config_path)
    os.makedirs(OUT_DIR, exist_ok=True)

    packed = []
    with zipfile.ZipFile(OUT_FILE, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for dirpath, dirnames, filenames in os.walk(SRC_DIR):
            dirnames[:] = sorted(d for d in dirnames if d not in {"data", "node_modules", ".git"})
            for name in sorted(filenames):
                if name in EXCLUDE_NAMES:
                    continue
                if os.path.splitext(name)[1].lower() in EXCLUDE_EXTS:
                    continue
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, SRC_DIR).replace(os.sep, "/")
                zf.write(full, rel)
                packed.append(rel)

    size_kb = os.path.getsize(OUT_FILE) / 1024.0
    print(f"OK: {OUT_FILE} ({size_kb:.1f} KB, {len(packed)} Dateien)")
    for item in packed:
        print("  -", item)


if __name__ == "__main__":
    main()
