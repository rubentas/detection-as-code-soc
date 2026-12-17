# Tuning log

Log perubahan rule berdasarkan hasil pengujian. Mencatat konteks, bukti, dan dampak setiap tuning.

| Tanggal | Rule | Masalah | Bukti | Perubahan | Hasil |
|---|---|---|---|---|---|
| 2026-11-27 | win_susp_portproxy_registry | v1 (CommandLine) meleset di `de_portforward_netsh_rdp_sysmon_13_1.evtx` | Sampel memakai sintaks singkat `netsh  I p a v l=8001 ...` | Deteksi pindah ke Sysmon EID 13 (key registry PortProxy) | TP 2/2 |
| 2026-11-27 | win_susp_eventlog_cleared | 24 file sampel lain ikut terdeteksi | Di 24 dari 24 file, EID 1102 atau 104 adalah record pertama: log dibersihkan peneliti sebelum merekam | Diterima: artefak dataset, bukan false positive logika | TP 2/2 |
| 2026-11-27 | win_susp_winlogon_shell_registry | Filter hanya mengecualikan `explorer.exe`, jadi nilai default Userinit akan alert | Nilai default `C:\Windows\system32\userinit.exe,` tidak cocok dengan filter | Tambah filter Shell dan Userinit default, masing-masing dengan nilai persis | TP 1/1 |
| 2026-11-27 | win_susp_service_install_cmd_imagepath | Tag `attack.lateral-movement` tidak dimiliki teknik yang di-tag | `tools/check_tags.py` membandingkan dengan ATT&CK v20.1 | Tag jadi persistence, privilege-escalation, execution | check_tags OK |
| 2026-12-14 | Semua rule | Baseline 1-2 jam direkam di akun labuser | FP = 0 untuk semua 10 rule | Tidak ada perubahan | 26/26 TP, FP 0/10 rule |