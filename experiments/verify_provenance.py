"""python experiments/verify_provenance.py [raw_dir]. Read-only integrity check: hashes, spans, schemas, splits, registration order, result provenance."""
import json, glob, hashlib, os, subprocess, collections, sys
from concurrent.futures import ThreadPoolExecutor
RAW=sys.argv[1] if len(sys.argv)>1 else "dataset/raw"
sha=lambda p: hashlib.sha256(open(p,"rb").read()).hexdigest()
M={os.path.basename(f)[:-5]:json.load(open(f,encoding="utf-8")) for f in glob.glob("dataset/manifests/*.json")}
def cap(e):
    m=M[e]; p=f"{RAW}/{e}/{e}.pcap"; want=(m.get("pcap") or {}).get("sha256")
    if not os.path.exists(p): return e,"no pcap in store"
    return e,("ok" if sha(p)==want else f"HASH {want}")
with ThreadPoolExecutor(6) as ex: R=dict(ex.map(cap,M))
print("manifests",len(M),"pcap hashes",collections.Counter("ok" if v=="ok" else v[:16] for v in R.values())); print([e for e,v in R.items() if v!="ok"])
print("missing span/absolute window:",[e for e,m in M.items() if not m.get("capture",{}).get("first_packet_ts") or any("start_ts" not in w for w in m.get("label_windows",[]))])
for f in sorted(glob.glob("experiments/splits/identity_phase3*.json")):
    s=json.load(open(f))["splits"]; P={k:{(e,d) for e in v["exp_ids"] for d in (v.get("device_ids") or ["*"])} for k,v in s.items()}
    E={k:set(v["exp_ids"]) for k,v in s.items()}; ov=[(a,b,len(P[a]&P[b])) for a in P for b in P if a<b and P[a]&P[b]]
    shared=sorted((a,b,len(E[a]&E[b])) for a in E for b in E if a<b and E[a]&E[b]); unk=[e for x in E.values() for e in x if e not in M]
    print(os.path.basename(f),{k:len(v) for k,v in E.items()},"pair overlap",ov,"captures shared",shared,"unknown",unk)
reg=[l for l in open("EXPERIMENT_REGISTRY.md",encoding="utf-8") if l.startswith("| E")]; ids=[l.split("|")[1].strip() for l in reg]
print("registry rows",len(ids),"duplicates",[k for k,v in collections.Counter(ids).items() if v>1],"wrong cell count",[l.split("|")[1] for l in reg if len(l.strip().strip("|").split(" | "))!=12][:8])
n=0; sch=collections.Counter(); ck=collections.Counter()
for f in glob.glob("experiments/results/E-M3-*/**/metrics.json",recursive=True):
    m=json.load(open(f)); n+=1; sch[(f.replace("\\","/").split("/")[2],m.get("schema_version"),len(m["data"].get("features",[])))]+=1
    if not m.get("git_commit") or subprocess.run(["git","cat-file","-e",m["git_commit"]],capture_output=True).returncode: ck["commit missing"]+=1
print("M3 result files",n,dict(ck) or "all commits exist"); [print("  ",*k,v) for k,v in sorted(sch.items(),key=str)]
v=json.load(open("experiments/results/E-M3-TCN-8/verdicts.json")); import datetime as d
r=d.datetime.fromisoformat(v["registered"]).timestamp(); print("TCN-8 seconds from registration to each capture:",sorted(round(t-r) for t in v["first_packet_ts"].values()))
print("H1a protocol changed since registration:",subprocess.run("git diff --stat 0d1f9a8 HEAD -- experiments/configs/m3_tcn_h1a_protocol.md",shell=True,capture_output=True,text=True).stdout or "no")
