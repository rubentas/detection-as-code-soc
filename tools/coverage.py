#!/usr/bin/env python3
"""Hasilkan peta coverage ATT&CK dari tag rule: tabel Markdown + layer ATT&CK Navigator."""
import json, re
from pathlib import Path

import yaml

TECH = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")
rows = {}
for f in sorted(Path("rules").rglob("*.yml")):
    r = yaml.safe_load(f.read_text(encoding="utf-8"))
    for tag in r.get("tags", []):
        m = TECH.match(tag)
        if m:
            rows.setdefault(m.group(1).upper(), []).append((r["title"], r.get("level", "?")))

out = Path("reports")
out.mkdir(exist_ok=True)

md = ["# ATT&CK coverage", "", f"Teknik tercakup: **{len(rows)}**", "",
      "| Teknik | Rule | Level |", "|---|---|---|"]
for tid, rules in sorted(rows.items()):
    for title, level in rules:
        md.append(f"| [{tid}](https://attack.mitre.org/techniques/{tid.replace('.', '/')}/) | {title} | {level} |")
(out / "coverage.md").write_text("\n".join(md) + "\n", encoding="utf-8")

layer = {
    "name": "Detection-as-Code coverage",
    "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
    "domain": "enterprise-attack",
    "description": "Teknik yang punya minimal satu rule Sigma teruji di repo ini.",
    "gradient": {"colors": ["#ffffff", "#2e86de"], "minValue": 0, "maxValue": 1},
    "techniques": [
        {"techniqueID": tid, "score": 1, "comment": "; ".join(t for t, _ in rules)}
        for tid, rules in sorted(rows.items())
    ],
}
(out / "attack-layer.json").write_text(json.dumps(layer, indent=2), encoding="utf-8")
print(f"{len(rows)} teknik -> reports/coverage.md, reports/attack-layer.json")
