"""E-P5-1 again with separate code: truth and stop time from the manifests, rates from the unit files. Imports nothing from models/novelty/p5.py. Run: python -m models.novelty.p5_recompute"""
import json, numpy as np, pandas as pd
from pathlib import Path
R=Path("experiments/results/E-P5-1"); S=json.load(open(R/"sets.json")); V=json.load(open(R/"summary.json"))["rows"]
M=lambda e: json.load(open(f"dataset/manifests/{e}.json"))
worst=0; got={"premise":[], "fpr":[], "recall":[]}
def cmp(a,b):
    global worst; worst=max(worst,abs(a-b)); return a
for st in ("P5-37","P5-41"):
    d=pd.read_csv(R/f"units_{st}.csv.gz"); man={e:M(e) for e in d.exp_id.unique()}
    d["stop"]=d.exp_id.map({e:m["capture"]["containers_stop_ts"] for e,m in man.items()})
    w={e:(m["label_windows"][0]["start_ts"],m["label_windows"][0]["end_ts"]) for e,m in man.items() if m["label_windows"]}
    d["ws"]=d.exp_id.map({e:x[0] for e,x in w.items()}); d["we"]=d.exp_id.map({e:x[1] for e,x in w.items()})
    P1=d.device_id=="smart-plug-01"; att=d.family!="benign"; tail=d.ts+2>d.stop
    inwin=(d.ts<=d.we)&(d.ts+2>=d.ws)&P1
    print("\n==",st,"units",len(d),"captures",len(man),"| attack units",int(att.sum()),"outside the log's window",int((att&~inwin).sum()),"| benign plug units overlapping window",int((inwin&~att).sum()),"| tail differs",int((tail!=d.after_stop).sum()))
    since=d.ts-d.groupby(["exp_id","device_id"]).ts.transform("min")
    print("first judged bin, s after first bin:",sorted(set(np.round(since[d.judged].groupby([d.exp_id,d.device_id]).min()))),"judged before 298 s:",int((d.judged&(since<298)).sum()),"attack units not judged:",int((att&~d.judged).sum()))
    prof=(d.profile_score>.5).to_numpy()
    F={"profile":[prof],"classifier":[(d[f"classifier_s{s}"]>=.5).to_numpy() for s in(0,1,2)],"forest":[(d[f"forest_s{s}"]>=.5).to_numpy() for s in(0,1,2)]}; F["both"]=[c&prof for c in F["classifier"]]
    ben=P1&d.judged&~tail&~att; at=P1&att&~tail; fam=sorted(set(d.family)-{"benign"})
    r=lambda n,m: float(np.mean([f[m.to_numpy()].mean() for f in F[n]]))
    for n in F:
        q=S[st][n]; x=[cmp(r(n,ben),q["fpr"]["mean"]),cmp(r(n,at),q["recall"]["mean"])]
        f1=[]
        for f in F[n]:
            m=(ben|at).to_numpy(); y=at.to_numpy()[m]; h=f[m]; g=lambda y,h:2*(y&h).sum()/max((y.sum()+h.sum()),1); f1.append((g(y,h)+g(~y,~h))/2)
        oth=[cmp(r(n,(d.device_id==v)&d.judged&~tail),q["fpr_other_plugs"][v]["mean"]) for v in("smart-plug-02","smart-plug-03")]
        b=q["binary"]; mf=b["macro_f1"] if not isinstance(b["macro_f1"],dict) else b["macro_f1"]["mean"]
        cmp(np.mean(f1),mf)
        print(f"{n:10s} FPR {x[0]:.4f} tail {r(n,P1&d.judged&~att):.4f} recall {x[1]:.4f} macroF1 {np.mean(f1):.4f} | plug2 {oth[0]:.4f} plug3 {oth[1]:.4f} |",{k:round(cmp(r(n,at&(d.family==k)),q["recall_by_family"][k]["mean"]),3) for k in fam},"| FPR by seed",[round(float(f[ben.to_numpy()].mean()),4) for f in F[n]],"recall by seed",[round(float(f[at.to_numpy()].mean()),3) for f in F[n]])
        print("           benign captures",round(r(n,ben&d.ws.isna()),4),"attack captures before",round(r(n,ben&(d.ts+2<d.ws)),4),"after",round(r(n,ben&(d.ts>d.we)),4),"| digest",{k:v for k,v in q["attacks"].items() if k!="list"})
    print("benign units",int(ben.sum()),"flagged by profile",int((ben&prof).sum()),"attack units",int(at.sum()),"missed",int((at&~prof).sum()),"| not judged share",S[st]["benign_share_not_judged"])
    print("inside observation, classifier/forest FPR",[S[st][n]["fpr_inside_observation"]["smart-plug-01"]["mean"] for n in("classifier","forest")])
    got["premise"].append(r("classifier",ben)); got["fpr"].append(r("profile",ben)); got["recall"].append(r("profile",at))
for (n,v),mine in zip(V.items(),got.values()): print("OK " if max(abs(a-b) for a,b in zip(mine,v["values"]))<1e-12 else "DIFF",n,[round(x,4) for x in mine],v["limit"],v["verdict"])
print("largest difference",worst)
