"""Append url/size/sha256 for files already downloaded with curl to the download log.

Usage: python -I iot23_log_existing.py LOG_JSON URL FILE [URL FILE ...]
"""
import hashlib, json, sys, time
from pathlib import Path

log = Path(sys.argv[1])
entries = json.loads(log.read_text()) if log.exists() else []
for url, f in zip(sys.argv[2::2], sys.argv[3::2]):
    h, n = hashlib.sha256(), 0
    with open(f, "rb") as fh:
        while c := fh.read(1 << 20):
            h.update(c); n += len(c)
    entries.append({"url": url, "file": Path(f).name, "bytes": n, "sha256": h.hexdigest(), "downloaded_on": time.strftime("%Y-%m-%d")})
log.write_text(json.dumps(entries, indent=1) + "\n")
