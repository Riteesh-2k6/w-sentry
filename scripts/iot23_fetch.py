"""Download one file from the official IoT-23 host and append url/name/size/sha256 to a download log.

Usage: python -I iot23_fetch.py URL DEST_FILE LOG_JSON
Downloads are untrusted data: this script only writes bytes and hashes them.
"""
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

url, dest, log = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
ALLOWED = ("https://mcfp.felk.cvut.cz/", "https://zenodo.org/", "https://www.stratosphereips.org/")
assert url.startswith(ALLOWED), "official hosts only"
dest.parent.mkdir(parents=True, exist_ok=True)
h = hashlib.sha256()
n = 0
with urllib.request.urlopen(url) as r, open(dest, "wb") as out:
    last_mod = r.headers.get("Last-Modified")
    while chunk := r.read(1 << 20):
        out.write(chunk)
        h.update(chunk)
        n += len(chunk)
rec = {"url": url, "file": dest.name, "bytes": n, "sha256": h.hexdigest(),
       "last_modified": last_mod, "downloaded_on": time.strftime("%Y-%m-%d")}
entries = json.loads(log.read_text()) if log.exists() else []
entries.append(rec)
log.write_text(json.dumps(entries, indent=1) + "\n")
print(json.dumps(rec))
