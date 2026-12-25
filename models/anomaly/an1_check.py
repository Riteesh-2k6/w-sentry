"""E-AN-1, after the verdict: why the attackers raise false alarms, and whether the verdict depends on them. Exploratory, changes no limit.

python -m models.anomaly.an1_check FILE.npz DIR     the cache and work folder of models.anomaly.an1
"""
import sys,numpy as np
from collections import Counter
from models.anomaly import an1 as A
from models.novelty import profile as P
CACHE,WORK=sys.argv[1:]; u,_=A.load(CACHE); t=A.table(u)
ben=(t['mode']=='full')&t['clean']&t['active']
def S(m,s):
    x=np.full(len(u.X),np.nan)
    for k in A.KINDS:
        z=np.load(f'{WORK}/{k}_{m}_{s}.npz'); x[z['ix']]=z['up']
    return x
p=S('profile',0)
for d in ('attacker-01','attacker-02'):
    f=np.flatnonzero(ben&(t['dev']==d)&(p>0.5))
    print(d,len(f),'flagged; hold attack packets',int(t['holds'][f].sum()))
    c=Counter(); feat=Counter(); pos=[]
    for i in f:
        r=u.rows[u.of[i]]; k=i-r['start']; w=np.flatnonzero(r['family']!='none')
        c[r['exp'].split('Z_')[1][:28]]+=1; pos.append(int(k-w[0]) if len(w) and k<w[0] else int(k-w[-1]) if len(w) else 0)
        st=u.standard(r)[0]; feat[P.FEATURES[int(((u.X[i]-u.X[st].max(0))/np.maximum(u.X[st].std(0),.3)).argmax())]]+=1
    print('  captures',len({u.of[i] for i in f}),c.most_common(6)); print('  largest feature',feat.most_common(4)); print('  units from the window (min,median,max before / after)',[ (min(q),int(np.median(q)),max(q),len(q)) for q in ([x for x in pos if x<0],[x for x in pos if x>0]) if q])
def verdict(drop):
    res={}
    for m,seeds in ((A.MAIN,A.SEEDS),('net_mem',A.SEEDS),('net',A.SEEDS),('profile',(0,)),('linear',(0,)),('mixture',(0,))):
        out=[]
        for s in seeds:
            x=S(m,s)
            own={d:x[ben&~drop&(t['dev']==d)&~np.isnan(x)] for d in A.KIND}
            own={d:v for d,v in own.items() if len(v)}
            thr={k:A.threshold([v for d,v in own.items() if A.KIND[d]!=k]) for k in A.KINDS}
            t2={**t,'clean':t['clean']&~drop}
            for n,th in {m:thr,**({'profile_frozen':dict.fromkeys(A.KINDS,.5)} if m=='profile' else {})}.items():
                r,_f=A.measure(u,t2,x,th); res.setdefault(n,[]).append(r)
    q={n:{'mean':{'fpr_mean':np.mean([r['fpr_mean'] for r in v]),'fpr_worst':max(np.mean([r['fpr'][d] for r in v]) for d in v[0]['fpr']),'usual':np.mean([r['usual']['mean_without_topic_by_attackers'] for r in v]),'weak':np.mean([r['weak']['mean'] for r in v]),'topic':np.mean([r['usual']['topic_by_attackers'] for r in v])}} for n,v in res.items()}
    for n,v in q.items(): print('  ',n,{k:round(float(x),3) for k,x in v['mean'].items()})
    print('  ',A.verdict(q))
print('--- without the attackers as normal devices'); verdict(np.isin(t['dev'],A.KINDS['attacker']))
print('--- without units that hold an attack packet outside the window'); verdict(t['holds'])
