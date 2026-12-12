#!/usr/bin/env python3
"""
/************************************************
File          : cleanup_probe_data.py
Version       : 1.2
Cycl.Compl.   : 8 (Linearer Ablauf über Dateien und Ersetzungen ohne Rekursion)
Cogn.Compl.   : 7 (Einfache Kontrollflüsse und flache Verarbeitungsstufen)
Erstellt      : 11.12.2026 15:00:00
Geändert      : 11.12.2026 15:15:00
Changelog     : Code auf Kernfunktionalität reduziert und Corner-Case-Overhead entfernt
*************************************************/
Stand-alone Skript zum Schwärzen (Redact) von HeatNexus Probe-Daten.
Ersetzt IPs, MAC-Adressen, Seriennummern, Neuron-IDs und Program-IDs.
"""

import argparse
import json
from pathlib import Path
import re
import sys

MAC_PATTERN = re.compile(r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
AUSKUNFT_PATTERN = re.compile(r'"(serialnumber|serialnr|checknumber|mac|ip|subnetmask|gateway|dns)"\s*:\s*"([^"<]+)"', re.I)

KENNUNGEN = {
    "39/112": "00:00:00:00:00:00",
    "39/115": "<seriennummer>",
}


def load_json(path: Path):
    """Liest JSON-Inhalte ein; liefert None bei Lesefehlern."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def collect_replacements(directory: Path, stems: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """Sammelt sensible Werte und erzeugt die Ersetzungs- und Rename-Tabellen."""
    replacements = {}
    ip_map = {}

    for idx, stem in enumerate(stems, start=1):
        if stem.startswith("anlage"):
            continue
        ip_map[stem] = f"anlage{idx}"

        # IP aus dem Dateistamm registrieren
        ip = re.sub(r"_\d+$", "", stem)
        if len(ip) >= 6:
            replacements[ip] = "<ip>"

        # Neuron- und Program-IDs aus Struktur & Menüs extrahieren
        menus = load_json(directory / f"{stem}_menus.json") or {}
        structure = load_json(directory / f"{stem}_structure.json") or menus.get("structure") or []

        for node in structure:
            if not isinstance(node, dict):
                continue
            if nid := node.get("neuronId"):
                replacements[str(nid)] = f"SN1-{len(replacements) + 1}"
            if pid := node.get("programId"):
                replacements[str(pid)] = f"PRG-{len(replacements) + 1}"

        # OIDs (MAC & Seriennummer) aus Funktions-Datenpunkten
        for fct in menus.get("functions", []):
            for oid, dp in (fct.get("datapoints") or {}).items():
                parts = oid.strip("/").split("/")
                gnmn = f"{parts[3]}/{parts[4]}" if len(parts) >= 5 else ""
                if gnmn in KENNUNGEN and (val := (dp or {}).get("value")):
                    replacements[str(val).strip()] = KENNUNGEN[gnmn]

    return replacements, ip_map


def process_directory(directory: Path):
    """Bereinigt alle Dateien im Zielverzeichnis und benennt sie um."""
    if not directory.is_dir():
        print(f"Fehler: Verzeichnis '{directory}' existiert nicht.")
        sys.exit(1)

    files = [f for f in directory.iterdir() if f.is_file() and f.suffix.lower() in {".json", ".csv", ".md", ".txt", ".xml"}]
    stems = sorted({f.name.split("_")[0] for f in files if "_" in f.name})

    replacements, ip_map = collect_replacements(directory, stems)

    # Ersetzungen anwenden (sortiert nach Länge absteigend, um Teilmatches zu vermeiden)
    sorted_repl = sorted(replacements.items(), key=lambda kv: len(kv[0]), reverse=True)

    for f in files:
        content = f.read_text(encoding="utf-8", errors="replace")

        # 1. Bekannte Bezeichner ersetzen
        for orig, placeholder in sorted_repl:
            content = content.replace(orig, placeholder)

        # 2. Übrige MACs und Auskunfts-Felder maskieren
        content = MAC_PATTERN.sub("00:00:00:00:00:00", content)
        content = AUSKUNFT_PATTERN.sub(r'"\1": "<\1>"', content)

        f.write_text(content, encoding="utf-8")

        # 3. Dateien umbenennen
        prefix = f.name.split("_")[0]
        if prefix in ip_map:
            new_name = ip_map[prefix] + f.name[len(prefix):]
            f.rename(f.with_name(new_name))

    print(f"Bereinigung abgeschlossen: {len(files)} Dateien verarbeitet.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Bereinigt sensible Daten in Probe-Dateien.")
    # probe liegt eine Ebene über dem tools-Ordner (root/tools/script.py -> root/probe)
    default_directory = Path(__file__).resolve().parent.parent / "probe"
    parser.add_argument("directory", nargs="?", default=str(default_directory), help="Verzeichnis mit den Probe-Dateien")
    args = parser.parse_args()
    process_directory(Path(args.directory))
