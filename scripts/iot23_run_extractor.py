"""Run feature-extractor/python/flowmeter.py on one downloaded PCAP and print a JSON line.

Usage: python -I iot23_run_extractor.py PCAP OUT_DIR   (PCAP may end in .xz)
Records magic/link type, wall time and the extractor's own summary.
"""
import json, lzma, shutil, struct, subprocess, sys, time
from pathlib import Path

src, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=True)
if src.suffix == ".xz":
    dst = out / src.stem
    with lzma.open(src) as i, open(dst, "wb") as o:
        shutil.copyfileobj(i, o)
    src = dst
head = open(src, "rb").read(24)
magic = struct.unpack("<I", head[:4])[0]
rec = {"pcap": src.name, "pcap_bytes": src.stat().st_size, "magic": hex(magic),
       "linktype": struct.unpack("<I", head[20:24])[0] & 0x0FFFFFFF if magic != 0x0A0D0D0A else None}
flow = Path(__file__).resolve().parent.parent / "feature-extractor" / "python" / "flowmeter.py"
t = time.time()
p = subprocess.run([sys.executable, "-I", str(flow), str(src), str(out / (src.name + ".csv"))],
                   capture_output=True, text=True)
rec["seconds"] = round(time.time() - t, 1)
rec["returncode"] = p.returncode
try:
    rec["summary"] = json.loads(p.stdout)
except ValueError:
    rec["stdout"] = p.stdout[-300:]
    rec["stderr"] = p.stderr[-300:]
print(json.dumps(rec))
