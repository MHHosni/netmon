"""Checks that every NetMon file matches the SHA-256 fingerprint in MANIFEST.sha256 before installing.
Catches corrupted downloads, incomplete unzips and edited files."""
import hashlib
import os
import sys

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.dirname(__file__)))
manifest = os.path.join(root, "MANIFEST.sha256")
if not os.path.exists(manifest):
    print("  MANIFEST.sha256 is missing - the package is incomplete.")
    sys.exit(2)
bad = []
with open(manifest, encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, name = line.split(None, 1)
        path = os.path.normpath(os.path.join(root, name))
        if not path.startswith(root):
            bad.append(name + " (invalid path)")
            continue
        try:
            with open(path, "rb") as fh:
                ok = hashlib.sha256(fh.read()).hexdigest() == digest.lower()
        except OSError:
            ok = False
        if not ok:
            bad.append(name)
if bad:
    print("  These files don't match the original package: " + ", ".join(bad))
    print("  Download NetMon again and unzip it into an empty folder.")
    sys.exit(1)
print("  Package verified: all files match their SHA-256 fingerprints.")
