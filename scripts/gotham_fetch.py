"""Fetch single members of GothamDataset2025.zip from Zenodo by HTTP range request (EXT-0, docs/external/plan.md). Stdlib only.

python -I scripts/gotham_fetch.py DEST LOG.json REGEX   members whose name matches REGEX; run it again to resume

.pcap members are unpacked to DEST; .csv members stay gzip-compressed (DEST/....csv.gz). zipfile checks every member against the zip's CRC-32
while reading; the log keeps size, CRC-32 and the sha256 of the unpacked bytes. An existing file is never overwritten.
"""
import gzip
import hashlib
import http.client
import io
import json
import re
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

URL = "https://zenodo.org/api/records/14502760/files/GothamDataset2025.zip/content"
SIZE = 23824968355  # Zenodo record 14502760, md5 7ca78c0517ccb3d2854e823678e0f206 (whole zip, not checkable from parts)


class Remote(io.RawIOBase):
    pos = 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = {0: 0, 1: self.pos, 2: SIZE}[whence] + offset
        return self.pos

    def readinto(self, buf):
        if self.pos >= SIZE:
            return 0
        want = {"Range": f"bytes={self.pos}-{min(SIZE, self.pos + len(buf)) - 1}"}
        for attempt in range(6):
            try:
                with urllib.request.urlopen(urllib.request.Request(URL, headers=want), timeout=60) as r:
                    if r.status != 206:
                        raise OSError(f"no partial content (HTTP {r.status})")
                    data = r.read()
                break
            except (OSError, http.client.HTTPException) as e:
                if attempt == 5:
                    raise
                print("retry", e, flush=True)
                time.sleep(int(getattr(e, "headers", None) and e.headers.get("Retry-After") or 0) or 5 * 2 ** attempt)
        buf[:len(data)] = data
        self.pos += len(data)
        return len(data)


def main(dest, log, pattern):
    dest, log = Path(dest), Path(log)
    done = json.loads(log.read_text()) if log.exists() else {}
    z = zipfile.ZipFile(io.BufferedReader(Remote(), 1 << 20))
    for i in sorted(z.infolist(), key=lambda i: i.header_offset):
        if i.is_dir() or not re.search(pattern, i.filename) or i.filename in done:
            continue
        out = dest / (i.filename + (".gz" if i.filename.endswith(".csv") else ""))
        if not out.resolve().is_relative_to(dest.resolve()) or out.exists():
            raise SystemExit(f"{out}: outside the target or already there without a log entry")
        out.parent.mkdir(parents=True, exist_ok=True)
        part, h = out.with_name(out.name + ".part"), hashlib.sha256()
        with z.open(i) as src, (gzip.open(part, "wb", 6) if out.suffix == ".gz" else open(part, "wb")) as dst:
            while block := src.read(1 << 20):
                h.update(block)
                dst.write(block)
        part.rename(out)
        done[i.filename] = {"bytes": i.file_size, "crc32": f"{i.CRC:08x}", "sha256": h.hexdigest()}
        log.write_text(json.dumps(done, indent=1, sort_keys=True))
        print(i.filename, i.file_size, flush=True)
    print("complete:", len(done), "members")


if __name__ == "__main__":
    main(*sys.argv[1:])
