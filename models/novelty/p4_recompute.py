"""Every L and G row of E-P4-1 and E-P4-2 again from the stored unit files, with none of the code of p4.py: python -m models.novelty.p4_recompute"""
import json, pandas as pd, numpy as np
from pathlib import Path
R=Path("experiments/results"); fz=json.load(open("experiments/configs/p4_frozen.json"))
UN=["smart-plug-02","camera-01","thermostat-01"]; F=["flood_tcp","flood_udp","flood_icmp","scan_port","scan_host","mqtt_auth_abuse","mqtt_topic_abuse"]
S1=json.load(open(R/"E-P4-1/summary.json"))["rows"]; S2=json.load(open(R/"E-P4-2/summary.json"))["rows"]
mine={}
def put(n,v): mine.setdefault(n,[]).append(v)
for st in ("P4-29","P4-31"):
    d=pd.read_csv(R/f"E-P4-1/units_{st}.csv.gz"); d["att"]=d.family!="benign"
    d["host"]=d.groupby(["exp_id","device_id"]).att.transform("any")
    kn=d.device_id.isin(fz["known_devices"]); un=d.device_id.isin(UN)
    w=d[un].groupby(["exp_id","device_id"]).agg(watch=("watch","sum"),judged=("judged","sum"),n=("k","size"))
    print(st,"units",len(d),"captures",d.exp_id.nunique(),"watch bins",sorted(set(w.watch)),"known all judged",bool(d[kn].judged.all()))
    g=lambda m,s:(d[m][f"p_s{s}"]>=.5).mean()
    def fl(s,base=False):
        c=d[f"p_s{s}"]>=.5
        return c if base else c.where(kn,d.profile_score>fz["unseen_threshold"])
    ins=(d.kind=="unseen_inside")&d.host
    M=lambda m,base=False:np.mean([fl(s,base)[m].mean() for s in (0,1,2)])
    for v in UN: put(f"L unseen FPR {v}",M((d.device_id==v)&d.judged&~d.att&~ins))
    for v in fz["known_devices"]:
        m=(d.device_id==v)&~d.host
        if m.any(): put(f"L known idle FPR {v}",M(m))
    m=(kn|un)&d.host&~ins&d.judged&~d.att
    put("L attacking device FPR against the frozen model",M(m)); put("_attdev_frozen",M(m,True))
    put("G recall condition A",M((d.kind=="known_attacker")&d.att)); put("G recall condition D against the frozen model",M((d.kind=="same_device")&d.att))
    put("G recall unseen devices",M((d.kind=="unseen_after")&d.att))
    e=pd.read_csv(R/f"E-P4-2/units_{st}.csv.gz"); b=e.family=="benign"; rec,fpr,gain=[],[],[]
    for f in F:
        t=e.family==f; pr=e[f"{f}/profile"]>fz["families"][f]["threshold"]
        rec.append(np.mean([((e[f"{f}/p_s{s}"]>=.5)|pr)[t].mean() for s in (0,1,2)])); fpr.append(np.mean([((e[f"{f}/p_s{s}"]>=.5)|pr)[b].mean() for s in (0,1,2)]))
        for s in (0,1,2):
            so=e[f"{f}/softmax_s{s}"]; c=e[f"{f}/p_s{s}"]>=.5; N=int(np.floor(.01*b.sum()+1e-9))
            def cut(x,k):  # smallest cut with at most k values above it
                x=np.sort(x)[::-1]; return x[k] if k<len(x) else -np.inf
            r1=(so>cut(so[b],N))[t].mean(); left=N-int((c&b).sum())
            r2=0 if left<0 else (c|(e[f"{f}/profile"]>cut(e[f"{f}/profile"][b&~c],left)))[t].mean()
            gain.append(r2-r1)
    put("L mean family recall",np.mean(rec)); put("L benign FPR, worst of the 7 family models",max(fpr)); put("L gain over maximum softmax at 1 % FPR",np.mean(gain))
    print("  family recall",dict(zip(F,np.round(rec,3))))
worst=0
for n,r in {**S1,**S2}.items():
    a,b=mine[n],r["values"]; diff=max(abs(x-(y if y is not None else np.nan)) for x,y in zip(a,b)); worst=max(worst,diff)
    print(f"{'OK ' if diff<1e-9 else 'DIFF'} {n:58s} {[round(x,4) for x in a]} limit {r['limit']} {r['verdict']} {r['seeds_on_the_wrong_side']}")
print("frozen att-dev",mine["_attdev_frozen"],"largest difference",worst)
