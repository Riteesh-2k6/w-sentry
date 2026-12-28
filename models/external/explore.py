"""After the scoring of E-EXT-1, exploratory, changes no verdict: tables behind docs/external/results.md. python -m models.external.explore"""
import json,pandas as pd,numpy as np
from models.novelty import profile as P, p4
from models.external import score as S
r=json.load(open('experiments/results/E-EXT-1/rates.json')); M=r['methods']; f=lambda x:'-' if x is None else f'{100*x:.1f}'
print('kind n |',*M)
for k,n in r['counted_benign_units'].items(): print(k,n,[f(M[m]['fpr'][k]) for m in M],'per h',[round(M[m]['alarms_per_hour'][k],1) for m in M])
for p,n in r['attack_units'].items(): print(p,n,[f(M[m]['recall_by_pair'][p]) for m in M],[ (M[m]['floods'][p]['flagged'],M[m]['floods'][p]['flagged_within_16s']) for m in M],M['profile']['floods'][p]['units_each'])
for k in('recall','balanced_accuracy','macro_f1'): print(k,[round(M[m][k],3) for m in M])
print('telnet',{v:[x[0]]+[f(M[m]['telnet_scan_sent'][v][1]) for m in M] for v,x in M['profile']['telnet_scan_sent'].items()})
for k,x in M['profile']['other_traffic'].items():
    if 'clean' in k or 'sent control' in k or 'sent amp' in k or 'sent login' in k: print(k,x[0],[f(M[m]['other_traffic'][k][1]) for m in M])
print('worst copies',sorted(((round(v,3),k) for k,v in M['profile']['fpr_by_copy'].items() if v is not None),reverse=True)[:8])
t=pd.read_csv("experiments/results/E-EXT-1/units.csv.gz"); g=S.counted(t)
# which features raise the profile's benign alarms
for k,x in t[t.scenario=='benign'].groupby('kind'):
    c={};n=0;fa=[]
    for v,y in x.groupby('device_id'):
        y=y.sort_values('k'); R=S.rows_of(y); X=P.matrix(R); w,j=p4.observed(R); top,sp=P.fit(X[w]); z=np.maximum(X-top,0)/sp; a=j&(y.active.values>0)&(z.max(1)>.5)
        n+=a.sum(); fa+=list(y.k.values[a])
        for i,m in enumerate(P.FEATURES): c[m]=c.get(m,0)+int((a&(z[:,i]>.5)).sum())
    print(k,int(n),sorted(c.items(),key=lambda q:-q[1])[:7])
b=t[g]; print('all benign pooled',{m:f(S.rate(t,m,g)) for m in S.METHODS})
print("\nevents, units with that packet: in the observation, counted, flagged | benign capture")
B=t[t.scenario=="benign"]
for kinds,col in ((("air-quality","building-monitor","domotic-monitor"),"tcp_pkts"),(("cooler-motor","hydraulic-system"),"icmp_pkts"),(("combined-cycle","combined-cycle-tls","city-power"),"arp_pkts")):
    for k in kinds:
        x=B[B.kind==k]; e=x[col]>0; c=S.counted(x)
        print(k,col,int((e&~x.judged).sum()),int((e&c).sum()),int((e&c&x.profile_s0).sum()),"alarms without it",int((c&~e&x.profile_s0).sum()),"values where flagged",x[col][c&x.profile_s0].value_counts().head(3).to_dict(),"not flagged",x[col][c&~x.profile_s0&e].value_counts().head(3).to_dict())
p=B[(B.kind=="predictive-maintenance")&S.counted(B)]; print("predictive-maintenance, network per seed",[round(p[f"network_s{s}"].mean(),3) for s in range(3)])
p=B[(B.kind=="cooler-motor")&S.counted(B)]; print("cooler-motor, forest per seed",[round(p[f"forest_s{s}"].mean(),3) for s in range(3)])

# ---- added after the review of the results text: is an alarm new behaviour or a larger count?
print("\nalarms on benign captures: a feature that was 0 in the 300 s | only larger counts, and by how much in packets")
SEEN = {}
for v, y in B.groupby("device_id"):
    y = y.sort_values("k"); w, _ = p4.observed(S.rows_of(y)); SEEN[v] = (P.fit(P.matrix(S.rows_of(y))[w]), w)
def split(y, mask):
    (top, sp), _ = SEEN[y.device_id.iloc[0]]
    X = P.matrix(S.rows_of(y))[mask.values]; over = (np.maximum(X - top, 0) / sp) > .5
    return (over & (top == 0)).any(1), over, np.expm1(X) - np.expm1(top)
for k, x in B.groupby("kind"):
    new = small = 0; diff = []; by = {}
    for v, y in x.groupby("device_id"):
        y = y.sort_values("k"); a = S.counted(y) & y.profile_s0
        if a.any():
            n, over, d = split(y, a); new += int(n.sum()); small += int((~n).sum()); by[v] = int((~n).sum())
            i = [P.FEATURES.index(f) for f in ("fwd_pkts", "bwd_pkts", "psh_cnt", "ack_cnt", "flows_seen", "new_flows", "arp_pkts")]
            diff += [round(np.where(o[i], q[i], 0).max()) for o, q in zip(over[~n], d[~n])]
    print(k, "new", new, "larger count", small, pd.Series(diff).value_counts().head(4).to_dict() if diff else "", sorted(by.items(), key=lambda q: -q[1])[:2])
print("\nfirst MQTT traffic (s) and median gap between sendings, benign captures")
for k in ("air-quality", "building-monitor", "domotic-monitor"):
    q = [y.k[y.tcp_pkts > 0].values * 2 for _, y in B[B.kind == k].groupby("device_id")]; q = [z[np.append(True, np.diff(z) > 60)] for z in q]
    print(k, [int(z[0]) for z in q], [float(np.median(np.diff(z))) for z in q])
print("first MQTT in mirai-infection", {v: int(y.k[y.tcp_pkts > 0].min() * 2) for v, y in t[(t.scenario == "mirai-infection") & (t.tcp_pkts > 0)].groupby("device_id")})
print("ping gaps", {k: float(np.median(np.concatenate([np.diff(y.k[y.icmp_pkts > 0].values * 2) for _, y in B[B.kind == k].groupby("device_id")]))) for k in ("cooler-motor", "hydraulic-system")})
print("\nclean units: alarms by a feature other than ARP; same-day profile on the units it judges")
for s, v in (("merlin", "building-monitor-1"), ("network-scanning", "building-monitor-1"), ("network-scanning", "air-quality-1")):
    y = t[(t.scenario == s) & (t.device_id == v)].sort_values("k").reset_index(drop=True); c = y.clean & (y.active > 0); a = c & y.profile_s0
    _, over, _ = split(y, a); arp = P.FEATURES.index("arp_pkts"); _, j = p4.observed(S.rows_of(y)); j = pd.Series(j)
    print(s, v, "clean", int(c.sum()), "flagged", int(a.sum()), "ARP over", int(over[:, arp].sum()), "ARP max on the benign day", round(float(np.expm1(SEEN[v][0][0][arp]))), "| judged by same-day", int((c & j).sum()), "flagged", int((c & j & y.own_profile_s0).sum()))
m = t[(t["sent scan_telnet"] > 0)]; print("\ntelnet units", len(m), "with control packets too", int((m["sent control"] > 0).sum()))
print("TCP maximum in the 300 s", {v: float(np.expm1(SEEN[v][0][0][P.FEATURES.index("tcp_pkts")])) for v in sorted(set(m.device_id))})
print("\nnetwork, per flood and seed: position of the first flagged unit counted from the first flood unit")
for v in S.FLOODERS:
    y = t[(t.scenario == "merlin") & (t.device_id == v)].set_index("k")
    for f in S.FLOODS:
        for r_ in S.bursts(y.index[y[f"sent {f}"] > 0]):
            print(v, f, "units", len(r_), [next((i for i in range(9) if y[f"network_s{s}"].get(r_[0] + i, False)), None) for s in range(3)])
for k, m_ in (("cooler-motor", "forest"), ("hydraulic-system", "profile"), ("predictive-maintenance", "network")): print(k, m_, {v[-2:]: round(x, 2) for v, x in M[m_]["fpr_by_copy"].items() if v.startswith(k)})
