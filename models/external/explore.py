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
