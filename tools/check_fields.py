#!/usr/bin/env python3
"""Cek rule bisa dieksekusi Chainsaw: semua field ada di mapping, judul tidak dikecualikan.

Field yang tidak ada di mapping TIDAK pernah match dan TIDAK menimbulkan error.
Judul yang ada di daftar `exclusions` mapping juga diam-diam tidak dijalankan.
"""
import sys
from pathlib import Path

import yaml

mapping = Path(sys.argv[1] if len(sys.argv) > 1 else "chainsaw/mappings/sigma-event-logs-all.yml")
m = yaml.safe_load(mapping.read_text(encoding="utf-8"))
mapped = {f["from"] for g in m.get("groups", []) for f in g.get("fields", [])}
excluded = {t.lower() for t in m.get("exclusions", [])}

bad = 0
for f in sorted(Path("rules").rglob("*.yml")):
    r = yaml.safe_load(f.read_text(encoding="utf-8"))
    fields = set()
    for name, body in r["detection"].items():
        if name in ("condition", "timeframe"):
            continue
        for block in body if isinstance(body, list) else [body]:
            if isinstance(block, dict):
                fields |= {k.split("|")[0] for k in block}
    missing = sorted(x for x in fields if x not in mapped)
    problems = []
    if missing:
        problems.append(f"field tidak ada di mapping: {missing}")
    if r["title"].lower() in excluded:
        problems.append("judul ada di exclusions mapping")
    if problems:
        bad += 1
    print(("FAIL " if problems else "OK   ") + f.name + (" -> " + "; ".join(problems) if problems else ""))
sys.exit(1 if bad else 0)
