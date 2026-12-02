#!/usr/bin/env python3
"""Cek tag ATT&CK semua rule terhadap data ATT&CK resmi terbaru (STIX).

Gagal jika: ID teknik tidak dikenal/revoked, atau tactic yang di-tag tidak sama
dengan tactic milik teknik-teknik yang di-tag. (sigma check tidak menangkap yang kedua.)
"""
import json, re, sys, urllib.request
from pathlib import Path

import yaml

URL = "https://github.com/mitre-attack/attack-stix-data/raw/refs/heads/master/enterprise-attack/enterprise-attack.json"
CACHE = Path(".cache/attack.json")
if not CACHE.exists():
    CACHE.parent.mkdir(exist_ok=True)
    print("[+] Mengunduh data ATT&CK (sekitar 55 MB)...")
    urllib.request.urlretrieve(URL, CACHE)

objs = json.loads(CACHE.read_text(encoding="utf-8"))["objects"]
version = next((o.get("x_mitre_version") for o in objs if o.get("type") == "x-mitre-collection"), "?")
tech = {}
for o in objs:
    if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
        for r in o.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                tech[r["external_id"].lower()] = {k["phase_name"] for k in o.get("kill_chain_phases", [])}

bad = 0
for f in sorted(Path("rules").rglob("*.yml")):
    tags = [t[7:] for t in yaml.safe_load(f.read_text(encoding="utf-8"))["tags"] if t.startswith("attack.")]
    ids = [t for t in tags if re.match(r"t\d{4}", t)]
    tactics = {t for t in tags if t not in ids}
    allowed = set().union(*[tech.get(t, set()) for t in ids])
    unknown = [t for t in ids if t not in tech]
    if unknown or tactics != allowed:
        bad += 1
        print(f"MISMATCH {f.name}: tactic-tag={sorted(tactics)} seharusnya={sorted(allowed)} ID-tak-dikenal={unknown}")
print(f"ATT&CK v{version}: {'OK, semua tag valid' if not bad else str(bad) + ' rule bermasalah'}")
sys.exit(1 if bad else 0)
