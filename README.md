# detection-as-code-soc
(https://github.com/rubentas/detection-as-code-soc/actions/workflows/ci.yml/badge.svg)

![CI]
Repo detection rules yang diperlakukan seperti software: setiap rule Sigma divalidasi,
dikonversi ke Splunk dan Elastic, lalu diuji otomatis ke sampel serangan publik
(EVTX-ATTACK-SAMPLES) dan ke log aktivitas normal (baseline) untuk mengukur false positive.

## Hasil terbaru
Lihat tab Actions (ringkasan tiap run) atau `reports/report.md` dari artifact CI.
Coverage ATT&CK: `reports/coverage.md` dan layer Navigator `reports/attack-layer.json`.

## Cara kerja
1. `sigma check` dan `tools/check_tags.py` memvalidasi sintaks serta tag ATT&CK (v20.1).
2. `sigma convert` (strict) membuktikan semua rule portable ke Splunk dan Elastic.
3. `tools/check_fields.py` memastikan rule benar-benar bisa dieksekusi Chainsaw.
4. `tools/run_tests.py` menjalankan tiap rule ke sampel serangan (`tests/cases.yml`) dan ke baseline.

## Menjalankan lokal
~~~
python -m venv .venv && .venv/bin/activate        # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python tools/bootstrap.py                         # Chainsaw (SHA256) + dataset (pinned)
python tools/run_tests.py --chainsaw ./chainsaw/chainsaw   # Windows: .\chainsaw\chainsaw.exe
~~~

## Keterbatasan
- Sampel serangan berasal dari lab, bukan lingkungan produksi.
- Baseline hanya satu mesin dan beberapa jam aktivitas: angka false positive adalah batas bawah.
- Tidak ada korelasi lintas-event; rule berbasis string bisa dihindari penyerang (lihat docs/tuning-log.md).

## Lisensi
Kode dan rule: MIT. Dataset dan Chainsaw tidak di-commit dan punya lisensi sendiri (GPL-3.0).
# detection-as-code-soc

![CI](https://github.com/rubentas/detection-as-code-soc/actions/workflows/ci.yml/badge.svg)

Repo detection rules yang diperlakukan seperti software: setiap rule Sigma divalidasi, dikonversi ke Splunk dan Elastic, lalu diuji otomatis ke sampel serangan publik (EVTX-ATTACK-SAMPLES) dan ke log aktivitas normal (baseline) untuk mengukur false positive.

## Hasil terbaru
Lihat tab Actions (ringkasan tiap run) atau `reports/report.md` dari artifact CI.
Coverage ATT&CK: `reports/coverage.md` dan layer Navigator `reports/attack-layer.json`.

## Cara kerja
1. `sigma check` dan `tools/check_tags.py` memvalidasi sintaks serta tag ATT&CK (v20.1).
2. `sigma convert` (strict) membuktikan semua rule portable ke Splunk dan Elastic.
3. `tools/check_fields.py` memastikan rule benar-benar bisa dieksekusi Chainsaw.
4. `tools/run_tests.py` menjalankan tiap rule ke sampel serangan (`tests/cases.yml`) dan ke baseline.

## Menjalankan lokal
```bash
python -m venv .venv && source .venv/Scripts/activate  # Windows: .\.venv\Scripts\Activate.ps1
pip install -r requirements.lock
python tools/bootstrap.py                         # Chainsaw (SHA256) + dataset (pinned)
python tools/run_tests.py --chainsaw ./chainsaw/chainsaw.exe   # Linux: ./chainsaw/chainsaw