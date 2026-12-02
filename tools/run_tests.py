#!/usr/bin/env python3
"""Detection-as-Code test runner (Sigma rules + Chainsaw).

Untuk setiap rule di tests/cases.yml:
  1. Jalankan Chainsaw dengan HANYA rule itu ke datasets/attack (sampel serangan publik).
  2. Setiap file di must_detect harus menghasilkan >= 1 hit  -> true positive.
  3. Hit di file lain dicatat sebagai "extra" (perlu direview manual, tidak otomatis gagal).
  4. Jalankan rule yang sama ke datasets/baseline (aktivitas normal) -> setiap hit = false positive.
Exit code 1 jika ada must_detect yang meleset atau false positive melebihi batas.
"""
import argparse, json, os, subprocess, sys, tempfile
from collections import Counter
from pathlib import Path

import yaml


def norm(p: str) -> str:
    return p.replace("\\", "/")


def hunt(chainsaw, mapping, rule, dataset, tmpdir):
    """Jalankan chainsaw untuk satu rule; kembalikan Counter {path_file: jumlah_hit}."""
    out = Path(tmpdir) / "hunt.json"
    out.unlink(missing_ok=True)
    cmd = [chainsaw, "hunt", str(dataset), "-s", str(rule), "--mapping", str(mapping),
           "--json", "-o", str(out), "-q", "--skip-errors"]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.exit(f"Chainsaw gagal ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
    if not out.exists():              # tidak ada deteksi -> file output tidak dibuat
        return Counter()
    data = json.loads(out.read_text(encoding="utf-8") or "[]")
    # kunci = path relatif terhadap folder dataset, jadi pencocokan bisa persis (tanpa endswith)
    return Counter(norm(os.path.relpath(d["document"]["path"], dataset)) for d in data)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chainsaw", default=os.environ.get("CHAINSAW", "chainsaw"))
    ap.add_argument("--mapping", default="chainsaw/mappings/sigma-event-logs-all.yml")
    ap.add_argument("--attack", default="datasets/attack")
    ap.add_argument("--baseline", default="datasets/baseline")
    ap.add_argument("--cases", default="tests/cases.yml")
    ap.add_argument("--out", default="reports")
    a = ap.parse_args()

    attack, baseline = Path(a.attack), Path(a.baseline)
    for label, path in (("chainsaw mapping", Path(a.mapping)), ("dataset attack", attack)):
        if not path.exists():
            sys.exit(f"{label} tidak ditemukan: {path}  (lihat README bagian Setup)")
    has_baseline = baseline.exists() and any(baseline.rglob("*.evtx"))
    cases = yaml.safe_load(Path(a.cases).read_text(encoding="utf-8"))["cases"]
    results, failed = [], False

    # Kebijakan: tidak boleh ada rule tanpa test case.
    tested = {str(Path(c["rule"])) for c in cases}
    untested = sorted(str(r) for r in Path("rules").rglob("*.yml") if str(r) not in tested)
    if untested:
        sys.exit("Rule tanpa test case (tambahkan ke tests/cases.yml):\n  " + "\n  ".join(untested))

    with tempfile.TemporaryDirectory() as tmp:
        for c in cases:
            rule = Path(c["rule"])
            meta = yaml.safe_load(rule.read_text(encoding="utf-8"))
            hits = hunt(a.chainsaw, a.mapping, rule, attack, tmp)
            expected = [norm(e) for e in c["must_detect"]]
            gone = [e for e in expected if not (attack / e).is_file()]
            if gone:
                sys.exit(f"must_detect tidak ada di dataset ({rule}): {gone}")
            detected = [e for e in expected if hits.get(e, 0) > 0]
            missed = [e for e in expected if e not in detected]
            extra = sorted(p for p in hits if p not in expected)
            fp = None
            if has_baseline:
                fp = sum(hunt(a.chainsaw, a.mapping, rule, baseline, tmp).values())
            limit = c.get("max_baseline_hits", 0)
            ok = not missed and (fp is None or fp <= limit)
            failed |= not ok
            results.append({
                "rule": str(rule), "title": meta["title"], "level": meta.get("level"),
                "attack": [t for t in meta.get("tags", []) if t.startswith("attack.t")],
                "expected": len(expected), "detected": len(detected), "missed": missed,
                "extra_files": len(extra), "extra": extra, "baseline_hits": fp, "passed": ok,
            })

    out = Path(a.out)
    out.mkdir(exist_ok=True)
    (out / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")

    tot_e = sum(r["expected"] for r in results)
    tot_d = sum(r["detected"] for r in results)
    lines = ["# Detection test report", "",
             f"Detection rate: **{tot_d}/{tot_e}** sampel serangan "
             f"({(100 * tot_d / tot_e) if tot_e else 0:.0f}%)", "",
             "| Rule | Level | ATT&CK | TP | Extra files | FP (baseline) | Status |",
             "|---|---|---|---|---|---|---|"]
    for r in results:
        fp = "n/a" if r["baseline_hits"] is None else r["baseline_hits"]
        lines.append(f"| {r['title']} | {r['level']} | {', '.join(t[7:].upper() for t in r['attack'])} "
                     f"| {r['detected']}/{r['expected']} | {r['extra_files']} | {fp} "
                     f"| {'PASS' if r['passed'] else 'FAIL'} |")
    if not has_baseline:
        lines += ["", "> Baseline belum ada: false positive TIDAK diukur."]
    report = "\n".join(lines) + "\n"
    (out / "report.md").write_text(report, encoding="utf-8")
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(report)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
