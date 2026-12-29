# Seraphite Headcount

Miscellaneous, 100 points

## Challenge

A fragmented Seraphite settlement register lists its residents in unusual arrangements. The missing names and positions were recorded indirectly through witness observations and comparisons between groups. Each surviving entry captures only part of the truth, but the full record might still be recovered from the combined evidence.

**Flag format:** `BYPASS_CTF{...}`

Handout: `Seraphite_Headcount.csv`, with columns `kind,index,data`.

## Analysis

The CSV holds two things. Three `census` rows are small logic puzzles, and the `notebook`, `page` and `body` rows form a chain of 21 encrypted notes. The `control` row says how they connect: the SHA256 of the compact JSON array of the three census answers is the first token.

The notebook row gives the encryption rule:

```
For record n (1-based), key=SHA256(UTF-8 previous_answer || salt bytes). HMAC-SHA256(key, uint16be(n) || uint32be(counter)) beginning counter 0, concatenate and XOR base64-decoded body; zlib inflate, check SHA256.
```

The answer to note n therefore opens note n+1. The key is a full SHA256 output, so the way through is to solve every note. The upside is that each step checks itself: a wrong answer fails to inflate or misses the page hash.

## Solution

### 1. Census token

| Census record | Puzzle | Method |
|---|---|---|
| Bunkroom table | 5x5 Latin square from adjacent pair sums | Try each value for the top-left cell and propagate the sums |
| Procession line | 8 residents with fixed offsets | Test all permutations |
| Witness groups | 13 yes/no witnesses with group counts | Test all 2^13 vectors |

The script tries every combination of surviving candidates and keeps the one that opens note 1. Save it as `core.py`; it also holds the decryption used for every note.

```python
import csv,json,sys,hashlib,hmac,zlib,base64,itertools,os
csv.field_size_limit(10**9)
W=os.path.dirname(os.path.abspath(__file__))
rows=list(csv.DictReader(open(os.path.join(W,'Seraphite_Headcount.csv'),newline='')))
C=[json.loads(r['data']) for r in rows if r['kind']=='census']
nb=json.loads([r for r in rows if r['kind']=='notebook'][0]['data']); salt=bytes.fromhex(nb['salt'])
P={}
for r in rows:
    if r['kind']=='page': j=json.loads(r['data']); P[j['number']]=j['sha256']
B={}
for r in rows:
    if r['kind']=='body': n,i=map(int,r['index'].split(':')); B.setdefault(n,{})[i]=r['data']
def unseal(n,prev):
    b=base64.b64decode(''.join(B[n][i] for i in sorted(B[n])))
    k=hashlib.sha256(prev.encode()+salt).digest(); s=b''; c=0
    while len(s)<len(b): s+=hmac.new(k,n.to_bytes(2,'big')+c.to_bytes(4,'big'),hashlib.sha256).digest(); c+=1
    try: p=zlib.decompress(bytes(x^y for x,y in zip(b,s)))
    except zlib.error: return None
    return p.decode() if hashlib.sha256(p).hexdigest()==P[n] else None
def census():
    c=C[0]; S=[]
    for a in range(1,6):
        g={(0,0):a}; ok=True; ch=True
        while ch:
            ch=False
            for r,q,r2,q2,s in c['sums']:
                for x,y in (((r,q),(r2,q2)),((r2,q2),(r,q))):
                    if x in g:
                        if y not in g: g[y]=s-g[x]; ch=True
                        elif g[y]!=s-g[x]: ok=False
            if not ok: break
        if ok:
            G=[[g[i,j] for j in range(5)] for i in range(5)]
            if all(sorted(l)==[1,2,3,4,5] for l in G+[list(z) for z in zip(*G)]): S.append(G)
    c=C[1]; L=[list(p) for p in itertools.permutations(range(8)) if all(p.index(b)-p.index(a)==d for a,b,d in c['offsets'])]
    c=C[2]; V=[list(v) for v in itertools.product((0,1),repeat=c['witnesses']) if all(sum(v[i] for i in g)==k for g,k in c['counts'])]
    return S,L,V
if __name__=='__main__':
    S,L,V=census(); print(len(S),len(L),len(V))
    for t in itertools.product(S,L,V):
        k=hashlib.sha256(json.dumps(list(t),separators=(',',':')).encode()).hexdigest()
        p=unseal(1,k)
        if p:
            json.dump([k],open(os.path.join(W,'answers.json'),'w')); open(os.path.join(W,'n1.txt'),'w',encoding='utf-8',newline='').write(p)
            print('OK',len(p))
```

### 2. The note chain

`step(n, ans)` tries an answer against the next note and saves both if it opens. Save this as `lib.py`:

```python
import json,os
from core import *
def step(n,ans):
    """ans = answer to note n; opens note n+1"""
    A=json.load(open(os.path.join(W,'answers.json')))
    p=unseal(n+1,ans)
    if p is None: print('WRONG',n,ans[:200]); return False
    A=A[:n]+[ans]; json.dump(A,open(os.path.join(W,'answers.json'),'w'))
    open(os.path.join(W,f'n{n+1}.txt'),'w',encoding='utf-8',newline='').write(p); print('RIGHT',n,ans[:100])
    return True
def note(n): 
    j=json.load(open(os.path.join(W,f'n{n}.txt'),encoding='utf-8')); return {e['name']:e.get('json',e.get('text',e)) for e in j['evidence']}
```

| Note | Problem | Method |
|---|---|---|
| 1 | Match a star plate to a catalogue under an unknown similarity transform | Fit from pairs of fiducials, refine by least squares, keep the fit with most matches |
| 2 | 24x24 nonogram with erased runs | Line patterns with propagation and depth-first search, pruned by quadrant and diagonal counts |
| 3 | 8x8 Latin square with cage sums | z3 |
| 4 | Exact cover of a holed board with polyforms | Backtracking on the piece with fewest placements |
| 5 | 3-D survey frames, one true and one false beacon | Vote on frame transforms, then random 4-station solves scored by agreement |
| 6 | Subset with fixed mass, flux and class counts | Meet in the middle |
| 7 | Gate schedules, then a constrained cheapest route | Brute-force period, phase and span; label-setting search over the route |
| 8 | 13x13 binary image with 63 missing cells | GF(2) elimination, then CRC32 over the free variables |
| 9 | Hidden graph from noisy neighbour sums | Random 25-probe solves per channel, keeping 0/1 solutions |
| 10 | Quadratic 8-bit permutation from noisy samples | Random GF(2) solves for each output bit, then invert the table |
| 11 | Minimum cut into two sets of 11 with quotas | Enumerate the left sets |
| 12 | Match 3-D scans to a reference cloud | Vote on translation for each signed axis permutation |
| 13 | Cheapest stable matching, 9 pairs | Enumerate all bijections |
| 14 | Cheapest 15-node path with precedence | Bitmask dynamic programming |
| 15 | Cheapest 4-colouring of 21 vertices | Branch and bound |
| 16 | 34-bit vector, 15 set, from two sums | Meet in the middle |
| 17 | 2-D survey frames and a beacon | Vote on frames, then scan every x in range |
| 18 | Hierarchy from noisy ultrametric distances | Take the most common reading per pair, then merge by height |
| 19 | Minimum-cost flow | Successive shortest paths |
| 20 | Station order with six false offsets | Shuffled propagation, keeping the layout with fewest violations |

Solvers for five of them follow. The others are described only by the table.

#### Note 1: star plate

Star positions are treated as complex numbers, so a similarity transform is `a*z + b`, with conjugation for a reflection. Pairs of fiducials propose transforms, least squares refines them, and the one that matches the most stars wins. The second plate in the note is a decoy and loses on match count.

```python
from lib import *
import numpy as np
N=note(1); st=N['catalog.json']['stars']; pl=N['plate.json']
ids=[s[0] for s in st]; Z=np.array([complex(s[1],s[2]) for s in st]); D=np.array([complex(*d) for d in pl['detected_stars']]); F=np.array([complex(*d) for d in pl['fiducials']])
ci=[ids.index(i) for i in pl['possible_fiducial_ids']]
res={}
for refl in (0,1):
    X=Z.conj() if refl else Z; Y=X[ci]
    for i in range(60):
        for j in range(60):
            if i==j: continue
            for p,q in ((0,3),(2,3)):
                a=(F[q]-F[p])/(Y[j]-Y[i])
                if not .78<abs(a)<2.45: continue
                b=F[p]-a*Y[i]
                d=abs(a*Y[None]+b-F[:,None]); m=d.argmin(1)
                if d.min(1).max()>12 or len(set(m))<5: continue
                xs=Y[m]; ys=F
                for _ in range(6):
                    M=np.c_[xs,np.ones(len(xs))]; a,b=np.linalg.lstsq(M,ys,rcond=None)[0]
                    dd=abs(a*X[None]+b-D[:,None]); k=dd.argmin(1); g=dd.min(1)<=4
                    xs=np.r_[Y[m],X[k[g]]]; ys=np.r_[F,D[g]]
                fr=abs(a*Y[m]+b-F).max()
                res[(refl,tuple(m))]=(int(g.sum()),fr,abs(a),sorted({ids[t] for t in k[g]}),sorted(ids[ci[t]] for t in m))
R=sorted(res.values(),key=lambda r:-r[0])
for r in R[:5]: print(r[:3],len(r[3]),r[4])
b=R[0]; step(1,','.join(b[3])+'|'+','.join(b[4]))
```

#### Note 6: subset with exact totals

Split the items into two halves, index the first by its mass, flux and class counts, and look up the complement of each subset of the second.

```python
from lib import *
N=list(note(6).values())[0]; I=N['items']
def half(L):
    out=[(0,0,(0,)*5,())]
    for i in L:
        out+=[(a+i['mass'],b+i['flux'],tuple(x+(j==i['class']) for j,x in enumerate(c)),s+(i['id'],)) for a,b,c,s in out]
    return out
d={}
for a,b,c,s in half(I[:18]): d.setdefault((a,b,c),[]).append(s)
for a,b,c,s in half(I[18:]):
    for u in d.get((N['total_mass']-a,N['total_flux']-b,tuple(x-y for x,y in zip(N['class_counts'],c))),[]):
        step(6,','.join(sorted(u+s)))
```

#### Note 8: image with missing cells

The parity checks are linear equations over GF(2). Elimination leaves a few free cells, which are enumerated against the CRC32.

```python
from lib import *
N=list(note(8).values())[0]
rows=[(sum(1<<c for c in p['cells']),p['parity']) for p in N['parities']]+[(1<<int(k),v) for k,v in N['known'].items()]
piv={}
for m,b in rows:
    for c,(pm,pb) in piv.items():
        if m>>c&1: m^=pm; b^=pb
    if not m: assert b==0; continue
    c=m.bit_length()-1
    for k in piv:
        if piv[k][0]>>c&1: piv[k]=(piv[k][0]^m,piv[k][1]^b)
    piv[c]=(m,b)
free=[i for i in range(169) if i not in piv]; print('free',len(free))
for z in range(1<<len(free)):
    f=sum(1<<c for i,c in enumerate(free) if z>>i&1)
    s=''.join(str(piv[i][1]^(bin(piv[i][0]&f).count('1')&1)) if i in piv else str(f>>i&1) for i in range(169))
    if zlib.crc32(s.encode())==N['checksum']:
        if step(8,s): break
```

#### Note 14: cheapest path with precedence

Dynamic programming over the set of visited nodes and the current node. Storing the path in the value also settles ties lexicographically.

```python
from lib import *
N=list(note(14).values())[0]; C=N['costs']; n=15; pre=[0]*n
for a,b in N['precedence']: pre[b]|=1<<a
lay={(1,0):(0,(0,))}
for _ in range(n-1):
    nx={}
    for (m,u),(c,p) in lay.items():
        for v in range(n):
            if m>>v&1 or C[u][v] is None or pre[v]&~m or (v==14 and m.bit_count()!=14): continue
            k=(m|1<<v,v); x=(c+C[u][v],p+(v,))
            if k not in nx or x<nx[k]: nx[k]=x
    lay=nx
c,p=min(lay.values()); step(14,f'{c}|'+','.join(map(str,p)))
```

#### Note 18: hierarchy from noisy distances

Take the most common reading per pair, then merge clusters in order of height.

```python
from lib import *
from collections import Counter,defaultdict
N=list(note(18).values())[0]; d=defaultdict(Counter)
for a,b,h in N['replicates']: d[min(a,b),max(a,b)][h]+=1
print(Counter(c.most_common(1)[0][1] for c in d.values()))
D={k:c.most_common(1)[0][0] for k,c in d.items()}
cl={l:frozenset([l]) for l in N['leaves']}; o=[]; ok=True
for h in sorted(set(D.values())):
    ps=[k for k,v in D.items() if v==h]; s=frozenset().union(*[cl[x] for p in ps for x in p]); parts={cl[x] for x in s}
    if len(parts)!=2 or len(ps)!=len(list(parts)[0])*len(list(parts)[1]): ok=False
    for x in s: cl[x]=s
    o.append(f'{h}:'+','.join(sorted(s)))
print(ok,len(o)); step(18,';'.join(o))
```

The answer to note 20 opens note 21, whose plaintext is the flag.

## Flag

```
BYPASS_CTF{n0_0n3_15_ju57_4_num83r}
```
