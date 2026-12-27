#!/usr/bin/env python3
"""Install the two already-reviewed Meson/Ninja wheels and emit measured bytes.

Run only inside the separately authorized production/diagnostic slot.
No index lookup, new dependency, redirect, floating version, or public artifact.
"""
import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import urllib.request

# Existing pins from staging #827 / notice-61-slot-manifest.json.
PINS = [
    {
        "filename": "meson-1.8.3-py3-none-any.whl",
        "bytes": 1014616,
        "sha256": "ef02b806ce0c5b6becd5bb5dc9fa67662320b29b337e7ace73e4354500590233",
        "url": "https://files.pythonhosted.org/packages/4b/bf/1a2f345a6e8908cd0b17c2f0a3c4f41667f724def84276ff1ce87d003594/meson-1.8.3-py3-none-any.whl"
    },
    {
        "filename": "ninja-1.11.1.4-py3-none-win_amd64.whl",
        "bytes": 296461,
        "sha256": "4617b3c12ff64b611a7d93fd9e378275512bb36eff8babff7c83f5116b4f8d66",
        "url": "https://files.pythonhosted.org/packages/5b/10/9b8fe9ac004847490cc7b54896124c01ce2d87d95dc60aabd0b8591addff/ninja-1.11.1.4-py3-none-win_amd64.whl"
    }
]
MARKER = "PGEXTWIN_MESON_NINJA_WHEEL_RECEIPT "

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def read_fact(path):
    h = hashlib.sha256()
    count = 0
    with path.open("rb") as f:
        for b in iter(lambda: f.read(65536), b""):
            h.update(b)
            count += len(b)
    return {"bytes": count, "sha256": h.hexdigest()}

def download(pin, path, opener):
    request = urllib.request.Request(
        pin["url"], headers={"User-Agent": "pgextwin-pinned-build-wheel",
                             "Accept": "application/octet-stream",
                             "Accept-Encoding": "identity"})
    count = 0
    h = hashlib.sha256()
    with opener.open(request, timeout=120) as response:
        if response.status != 200 or response.geturl() != pin["url"]:
            raise RuntimeError("fixed wheel origin/status mismatch")
        with path.open("xb") as target:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                count += len(chunk)
                if count > pin["bytes"]:
                    raise RuntimeError("fixed wheel exceeds expected size")
                h.update(chunk)
                target.write(chunk)
    observation = {"bytes": count, "sha256": h.hexdigest()}
    expected = {"bytes": pin["bytes"], "sha256": pin["sha256"]}
    if observation != expected or read_fact(path) != observation:
        raise RuntimeError("fixed wheel byte identity mismatch")
    return {"filename": pin["filename"],
            "download": {"origin": pin["url"], **observation, "redirectCount": 0}}

def install_and_observe(extension, pg_major, *, opener=None, run=subprocess.run, pins=PINS):
    # The CLI exposes no override for pins, transport, or installer.
    if opener is None:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect())
    with tempfile.TemporaryDirectory(prefix="pgextwin-meson-ninja-") as temporary:
        root = pathlib.Path(temporary)
        records = [download(pin, root / pin["filename"], opener) for pin in pins]
        # Exactly these measured files, not a resolver-selected or cached wheel.
        installed = run([sys.executable, "-m", "pip", "--isolated", "install",
                         "--disable-pip-version-check", "--quiet", "--no-index",
                         "--no-deps", "--no-cache-dir", "--force-reinstall",
                         *[str(root / pin["filename"]) for pin in pins]],
                        timeout=300, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if installed.returncode != 0:
            raise RuntimeError("fixed local wheel installation failed")
        for record in records:
            expected = {k: record["download"][k] for k in ("bytes", "sha256")}
            if read_fact(root / record["filename"]) != expected:
                raise RuntimeError("fixed wheel changed during installation")
    if root.exists():
        raise RuntimeError("owned wheel temporary directory was not removed")
    return {"extension": extension, "pgMajor": pg_major,
            "kind": "meson-ninja-pypi-wheels", "downloads": records,
            "originalsDeleted": True, "rawOriginalsUploaded": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extension", choices=("orafce", "pg_stat_monitor"), required=True)
    parser.add_argument("--pg-major", type=int, choices=range(15, 20), required=True)
    args = parser.parse_args()
    try:
        receipt = install_and_observe(args.extension, args.pg_major)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        # Do not print a local path, raw wheel, or any acquisition credentials.
        print("Fixed local Meson/Ninja receipt unavailable: " + type(exc).__name__, file=sys.stderr)
        return 1
    print(MARKER + json.dumps(receipt, sort_keys=True, separators=(",", ":")))
    return 0

if __name__ == "__main__":
    sys.exit(main())
