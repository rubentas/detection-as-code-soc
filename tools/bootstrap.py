#!/usr/bin/env python3
"""Unduh Chainsaw (diverifikasi SHA256) dan dataset EVTX-ATTACK-SAMPLES (dipin ke satu commit).

Satu sumber kebenaran untuk versi dan hash: dipakai di laptop lo dan di CI.
Pemakaian: python tools/bootstrap.py [--platform windows|linux] [--dest .] [--skip-dataset]
"""
import argparse, hashlib, platform, subprocess, sys, tarfile, urllib.request, zipfile
from pathlib import Path

CHAINSAW_VERSION = "v2.18.0"
ASSETS = {  # nama file rilis -> sha256 (dihitung dari unduhan rilis v2.18.0)
    "linux": ("chainsaw_x86_64-unknown-linux-gnu.tar.gz",
              "66dcbe261fac77d342f51a97a33f718e6bb485232c29248e590d88f2db0718e6"),
    "windows": ("chainsaw_x86_64-pc-windows-msvc.zip",
                "acc8fa8c8dd57677c0c6af74606fd19ad66e6d10de7d5e7c62069d9001fb7e50"),
}
RELEASE_URL = "https://github.com/WithSecureOpenSource/chainsaw/releases/download/{v}/{name}"
DATASET_URL = "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git"
DATASET_SHA = "4ceed2f4706daf601c212a8f91c113dd85349a2c"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def install_chainsaw(dest: Path, plat: str):
    name, want = ASSETS[plat]
    archive = dest / name
    print(f"[+] Mengunduh Chainsaw {CHAINSAW_VERSION} ({name})")
    urllib.request.urlretrieve(RELEASE_URL.format(v=CHAINSAW_VERSION, name=name), archive)
    got = sha256(archive)
    if got != want:
        archive.unlink()
        sys.exit(f"[x] SHA256 TIDAK COCOK untuk {name}\n    diharapkan: {want}\n    didapat   : {got}")
    print("[+] SHA256 cocok")
    if name.endswith(".zip"):
        zipfile.ZipFile(archive).extractall(dest)
    else:
        with tarfile.open(archive) as t:
            t.extractall(dest)
    archive.unlink()
    print(f"[+] Chainsaw terpasang di {dest / 'chainsaw'}")


def git(*args):
    subprocess.run(["git", *args], check=True)


def install_dataset(path: Path):
    if not path.exists():
        print("[+] Clone EVTX-ATTACK-SAMPLES (sekitar 50 MB)")
        git("clone", "--quiet", DATASET_URL, str(path))
    git("-C", str(path), "checkout", "--quiet", DATASET_SHA)
    head = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                          capture_output=True, text=True, check=True).stdout.strip()
    if head != DATASET_SHA:
        sys.exit(f"[x] Dataset di commit {head}, bukan {DATASET_SHA}")
    print(f"[+] Dataset dipin ke {DATASET_SHA[:7]}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", choices=sorted(ASSETS),
                    default={"Windows": "windows", "Linux": "linux"}.get(platform.system()))
    ap.add_argument("--dest", default=".")
    ap.add_argument("--skip-chainsaw", action="store_true")
    ap.add_argument("--skip-dataset", action="store_true")
    a = ap.parse_args()
    if not a.platform:
        sys.exit("Platform tidak didukung otomatis (macOS?): unduh Chainsaw manual, pakai --skip-chainsaw.")
    dest = Path(a.dest)
    if not a.skip_chainsaw:
        install_chainsaw(dest, a.platform)
    if not a.skip_dataset:
        install_dataset(dest / "datasets" / "attack")


if __name__ == "__main__":
    main()
