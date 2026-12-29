# Firefly Infected Trials

Miscellaneous, 150 points

## Challenge

Beneath the abandoned Firefly hospital, researchers left a notebook documenting a succession of experiments involving an unfamiliar device. Some observations describe its internal behavior, while others record incomplete results from earlier trials. The notebook appears to follow a deliberate progression, with the outcome of one experiment necessary to understand another. Its final pages may reveal what the researchers discovered.

**Flag format:** `BYPASS_CTF{...}`

Handout: `Firefly_Infected_Trials.json`, with a `register` that explains the encryption, a readable `first_experiment`, 33 `sealed_experiments` and a `sealed_archive`.

## Analysis

There are two chains, one inside the other. The outer chain has 33 logic and circuit puzzles, and each result decrypts the next record. The last result opens record 34, a token for the sealed archive. That archive is a second JSON file ("second set") with 20 records of its own, and record 20 is the flag.

## Solution

### 1. Outer chain

The key for each record is the SHA-256 of the previous result as compact JSON, and the keystream is SHA3-256 in counter mode. Save this as `lib.py` next to the handout. `opn(num, result)` tries a result on record `num` and writes `pNN.json` when the digest matches. It tries the JSON with and without sorted keys, because the register only says "canonical JSON".

```python
import json,hashlib,os
B=os.path.dirname(os.path.abspath(__file__))
D=json.load(open(B+'/Firefly_Infected_Trials.json',encoding='utf8'))
def cj(x): return json.dumps(x,separators=(',',':'),ensure_ascii=True)
def opn(num,res):
    for srt in (0,1):
        t=json.dumps(res,separators=(',',':'),ensure_ascii=True,sort_keys=bool(srt)).encode()
        k=hashlib.sha256(t).digest()
        e=[e for e in D['sealed_experiments'] if e['number']==num][0]
        c=bytes.fromhex(e['ciphertext']);n=bytes.fromhex(e['nonce'])
        s=b''.join(hashlib.sha3_256(k+n+i.to_bytes(4,'big')).digest() for i in range(len(c)//32+1))
        p=bytes(a^b for a,b in zip(c,s))
        if hashlib.sha256(p).hexdigest()==e['digest']:
            open(B+'/p%02d.json'%num,'wb').write(p); return p
    return None
def load(n):
    return json.load(open(B+'/p%02d.json'%n,encoding='utf8')) if n>1 else D['first_experiment']
```

| Records | Topics |
|---|---|
| 1-5 | Recover gate types, wiring, hidden labels, reversible gate order and two faulty gates from noisy traces |
| 6-9 | Reduced decision diagram, exact output probability, minimum sum of products, satisfiability |
| 10-13 | Ternary gates, multiplexer wiring, undoing a comparator network, inverting a binary polynomial product |
| 14-17 | Monotone fixed points, weighted model counting, event-driven circuit simulation, integer accumulators |
| 18-22 | Noisy parity, minimum-cost cover, maximum-weight independent set, Walsh spectrum, shift register |
| 23-27 | Fault injection, permutation cycles, distinguishing words for an automaton, input sensitivity, permuted probes |
| 28-33 | Hamming distances, state cycles, forced variables, word counts mod 1000000007, threshold decoding, XOR constraints |

Experiment 1 gives the wiring but not the gate types. The trace is noisy, so each gate gets the type with the fewest mismatches:

```python
from lib import *
d=load(1)['data'];T=d['trace'];n=d['input_count']
G={'AND':lambda a,b:a&b,'OR':lambda a,b:a|b,'XOR':lambda a,b:a^b,'NAND':lambda a,b:1-(a&b),'NOR':lambda a,b:1-(a|b),'XNOR':lambda a,b:1-(a^b)}
r=[]
for i,(a,b) in enumerate(d['wires']):
    s=sorted((sum(g(t[a],t[b])!=t[n+i] for t in T),k) for k,g in G.items()); r.append(s[0][1]); print(s[:3])
p=opn(2,r); print(cj(r),bool(p))
```

Experiment 4 gives a set of reversible gates in unknown order. Bit-slicing all probes into one integer per wire makes testing every permutation cheap. The matching order is then run backwards from the terminal state:

```python
from lib import *
from itertools import permutations
d=load(4)['data'];P=d['probes'];O=d['operations'];n=12
bs=lambda k:[sum(p[k][i]<<j for j,p in enumerate(P)) for i in range(n)]
I=bs(0);Z=bs(1)
def ap(w,g):
    o,a,b,c=g
    if o=='CNOT': w[c]^=w[a]
    elif o=='TOFFOLI': w[c]^=w[a]&w[b]
    else:
        t=(w[b]^w[c])&w[a]; w[b]^=t; w[c]^=t
S=set()
for q in permutations(O):
    w=I[:]
    for g in q: ap(w,g)
    if w==Z:
        t=d['terminal'][:]
        for g in q[::-1]: ap(t,g)
        S.add(tuple(t))
print(S)
for t in S:
    p=opn(5,list(t))
```

Experiment 16 is an event-driven circuit simulation with a delay per gate. The specification can be read two ways about re-evaluating a gate when its input is rewritten with the same value, so both variants are tried:

```python
from lib import *
import heapq
G={'AND':lambda a,b:a&b,'OR':lambda a,b:a|b,'XOR':lambda a,b:a^b,'NAND':lambda a,b:1-(a&b),'NOR':lambda a,b:1-(a|b),'XNOR':lambda a,b:1-(a^b)}
d=load(16)['data'];n=d['input_count'];E=d['edges'];O=d['operations']
for var in (0,1):
    w=[0]*n
    for (a,b),o in zip(E,O): w.append(G[o](w[a],w[b]))
    q=[(t,i,a,v) for i,(t,a,v) in enumerate(d['input_events'])];heapq.heapify(q);s=len(q);R=[]
    while q:
        t=q[0][0];ch=set()
        while q and q[0][0]==t:
            _,_,a,v=heapq.heappop(q)
            if w[a]!=v or var: ch.add(a)
            if w[a]!=v:
                w[a]=v
                if a==len(w)-1: R.append([t,a,v])
        for i,(a,b) in enumerate(E):
            if a in ch or b in ch:
                heapq.heappush(q,(t+d['delays'][i],s,n+i,G[O[i]](w[a],w[b])));s+=1
    p=opn(17,R);print(len(R),bool(p))
    if p: break
```

The other experiments are listed in the table only.

### 2. Open the archive

The last experiment is solved by testing all 256 masks against the XOR constraints. Its result opens record 34, whose text is the archive token. The archive uses HMAC-SHA256 in counter mode and zlib:

```python
from lib import *
import hmac,base64,zlib
d=load(33)['data']
r=[x for x in range(256) if all((x>>a&1)^(x>>b&1)==v for a,b,v in d['constraints'])]
p=opn(34,r);print(r,p and p[:300])
if p:
    tok=p.strip();A=D['sealed_archive'];h=A['descriptor'];c=base64.b64decode(A['data']);n=bytes.fromhex(h['nonce'])
    k=hashlib.sha256(tok).digest()
    s=b''.join(hmac.new(k,n+i.to_bytes(4,'big'),hashlib.sha256).digest() for i in range(len(c)//32+1))
    o=zlib.decompress(bytes(a^b for a,b in zip(c,s)))
    print(len(o),h['bytes'],hashlib.sha256(o).hexdigest()==h['sha256'],b'BYPASS_CTF{' in o)
    open(B+'/inner.json','wb').write(o)
```

### 3. Inner chain

Each inner record is encrypted with SHAKE-256 over the prefix `IL`, the record number and the previous record's answers joined by newlines. Save this as `lib2.py`:

```python
import sys
import json,hashlib,os,zlib
B=os.path.dirname(os.path.abspath(__file__))
I=json.load(open(B+'/inner.json',encoding='utf8'))
def cj(x): return json.dumps(x,separators=(',',':'),ensure_ascii=True)
def go(n):
    """open record n with stored answer n-1"""
    prev=open(B+'/a%02d.txt'%(n-1),'rb').read()
    c=bytes.fromhex(I['archive'][n-1])
    s=hashlib.shake_256(b'IL'+n.to_bytes(4,'big')+prev).digest(len(c))
    try: p=zlib.decompress(bytes(a^b for a,b in zip(c,s)))
    except zlib.error as e: print('FAIL',e);return False
    open(B+'/q%02d.json'%n,'wb').write(p);return True
def load(n): return json.load(open(B+'/q%02d.json'%n,encoding='utf8'))
def ans(n,L):
    s='\n'.join(x if isinstance(x,str) else cj(x) for x in L)
    open(B+'/a%02d.txt'%n,'wb').write(s.encode());print(s[:200]);return go(n+1)
def J(n,i,name=None):
    o=load(n)['cases'][i]['observations']
    return next(x for x in o if name in(None,x['name']))['json']
```

The string that opens record 1 is hidden in masked linear observations. Each group is a 64-bit system over GF(2), and the joined solutions have a CRC32 in the configuration:

```python
from lib2 import *
import zlib
M=[int(x,16) for x in I['mask_rows']];o=b''
for ob in I['observations']:
    pv={}
    for r,v in ob:
        x=M[r]|(v<<64)
        for b in sorted(pv,reverse=True):
            if x>>b&1: x^=pv[b]
        lo=x&(2**64-1)
        if not lo:
            if x: print('inconsistent')
            continue
        b=lo.bit_length()-1
        for k in pv:
            if pv[k]>>b&1: pv[k]^=x
        pv[b]=x
    print(len(pv),end=' ')
    o+=sum((x>>64&1)<<b for b,x in pv.items() if (x&(2**64-1))==1<<b).to_bytes(8,'little')
o=o[:I['configuration']['dispatch_bytes']];print(o,zlib.crc32(o)==I['configuration']['dispatch_crc'])
if zlib.crc32(o)==I['configuration']['dispatch_crc']:
    open(B+'/a00.txt','wb').write(o);go(1)
```

Records 1 to 19 hold two puzzles each:

| Record | Puzzles |
|---|---|
| 1 | Reversible cellular automaton; 13x13 parity image |
| 2 | Two polynomials with unordered shares; cheapest hidden-state path |
| 3 | 20-register VM; modular comparison machine |
| 4 | 24x24 nonogram; root of a 43-label cycle |
| 5 | Inventory subset by exact totals; assignment of 11 instruments to sites |
| 6 | Bin packing with conflicts; 16-bit VM |
| 7 | Residue clocks with faulty channels; VM with packed instructions |
| 8 | Hidden network from neighbour sums; seating order |
| 9 | Postfix calculator with unknown operators; 8x8 caged Latin square |
| 10 | Four-byte instruction machine; Hamming(7,4) behind a faulty serializer |
| 11 | Sparse quadratic over F257; cheapest parse tree |
| 12 | Triangular quadratic bit map; four-channel graph colouring |
| 13 | Cheapest stable matching; damaged projection grid |
| 14 | Input/output automaton; 20-bit affine encoder |
| 15 | Polyform tiling; two instruments with a shared affine model |
| 16 | Affine operations over F65537; reversible square updates |
| 17 | 32-bit mixer with common parity; 34-bit vector from two sums |
| 18 | Polygon triangulation; balanced graph partition |
| 19 | Quadratic 8-bit permutation; 32-bit permutation and mask |

Record 9 as an example of the format. The first case tries all 720 assignments of six operators, and the second is a caged Latin square solved by backtracking on the cell with the fewest candidates:

```python
from lib2 import *
from itertools import permutations
G={'ADD':lambda a,b:a+b&255,'SUB':lambda a,b:a-b&255,'MUL':lambda a,b:a*b&255,'XOR':lambda a,b:a^b,'ROL':lambda a,b:(a<<b%8|a>>(8-b%8))&255,'MIX':lambda a,b:3*a+5*b&255}
d=J(9,0);T=d['operators']
def ev(e,m):
    s=[]
    for t in e:
        if isinstance(t,str): b=s.pop();a=s.pop();s.append(G[m[t]](a,b))
        else: s.append(t)
    return s[0]
R=sorted((sum(ev(c['expression'],m)!=c['result'] for c in d['calibration']),i,m) for i,m in enumerate(dict(zip(T,q)) for q in permutations(G)))
m=R[0][2];o=bytes(ev(e,m) for e in d['program']);print(R[0][0],R[1][0],zlib.crc32(o)==d['crc32'],o)
a1=o.decode()+'|'+','.join('%s:%s'%(t,m[t]) for t in sorted(T))
d=J(9,1);n=d['size'];g=[0]*(n*n)
for c,v in d['givens']: g[c]=v
cg={c:k for k in d['cages'] for c in k['cells']};S=[]
def cand(i):
    r,c=divmod(i,n);u={g[r*n+k] for k in range(n)}|{g[k*n+c] for k in range(n)};k=cg.get(i);o=[]
    for v in range(1,n+1):
        if v in u: continue
        if k:
            s=sum(g[x] for x in k['cells'])+v;e=sum(g[x]==0 for x in k['cells'])-1
            if not s+e<=k['sum']<=s+n*e: continue
        o.append(v)
    return o
def go():
    if len(S)>1: return
    b=None
    for i in range(n*n):
        if not g[i]:
            c=cand(i)
            if b is None or len(c)<len(b[1]): b=(i,c)
            if not c: return
    if b is None: S.append(''.join(map(str,g)));return
    for v in b[1]: g[b[0]]=v;go()
    g[b[0]]=0
go();print(len(S))
ans(9,[a1,S[0]])
```

Record 4 has a 24x24 nonogram in which some run lengths are missing but line totals, quadrant counts and diagonal counts are given. The solver lists every possible pattern per line, propagates cells that agree in all patterns, and branches on the line with the fewest left. The second case follows a label cycle one step back.

```python
from lib2 import *
import numpy as np
d=J(4,0);n=d['size']
def fills(R,T):
    k=R.count(None);rem=T-sum(x for x in R if x)
    def comp(k,s):
        if k==0:
            if s==0: yield []
            return
        for f in range(1,s-k+2):
            for r in comp(k-1,s-f): yield [f]+r
    for c in comp(k,rem):
        it=iter(c);yield [x if x is not None else next(it) for x in R]
def lines(R,T):
    out=[]
    def go(i,pos,cur,r):
        if i==len(r): out.append(cur+[0]*(n-len(cur)));return
        need=sum(r[i:])+len(r)-i-1
        for s in range(pos,n-need+1):
            c=cur+[0]*(s-len(cur))+[1]*r[i]
            go(i+1,len(c)+1,c,r)
    for r in fills(R,T): go(0,0,[],r)
    return np.array(out,np.int8)
L=[lines(x['runs'],x['total']) for x in d['rows']]+[lines(x['runs'],x['total']) for x in d['columns']]
print(max(map(len,L)))
h=n//2;ii=np.arange(n)
cnt=[(np.s_[:h,:h],d['quadrants'][0]),(np.s_[:h,h:],d['quadrants'][1]),(np.s_[h:,:h],d['quadrants'][2]),(np.s_[h:,h:],d['quadrants'][3]),((ii,ii),d['diagonals'][0]),((ii,n-1-ii),d['diagonals'][1])]
def prop(G,L):
    G=G.copy();L=list(L)
    while 1:
        o=G.copy()
        for i in range(2*n):
            v=G[i] if i<n else G[:,i-n]
            k=v>=0;A=L[i]
            A=A[(A[:,k]==v[k]).all(1)]
            if not len(A): return None
            L[i]=A;s=A.sum(0);v[s==0]=0;v[s==len(A)]=1
        for sl,t in cnt:
            v=G[sl];a=(v==1).sum();u=(v<0).sum()
            if a>t or a+u<t: return None
            if u and a==t: G[sl]=np.where(v<0,0,v)
            elif u and a+u==t: G[sl]=np.where(v<0,1,v)
        if (o==G).all(): return G,L
S=[]
def dfs(G,L):
    z=prop(G,L)
    if z is None or len(S)>1: return
    G,L=z
    if (G>=0).all(): S.append(G);return
    i=min((i for i in range(2*n) if len(L[i])>1),key=lambda i:len(L[i]))
    for a in L[i]:
        H=G.copy()
        if i<n: H[i]=a
        else: H[:,i-n]=a
        dfs(H,L)
dfs(np.full((n,n),-1,np.int8),L);print(len(S))
a1=''.join(map(str,S[0].ravel()))
d=J(4,1);inv={c:b for a,b,c in d['probes']}
a2=','.join(str(inv[t]) for t in d['target']);print(hashlib.sha256(a2.encode()).hexdigest()==d['answer_sha256'])
ans(4,[a1,a2])
```

The solvers for the remaining inner records are not reproduced here. The answer to record 19 opens record 20, which is the flag in plain text.

## Flag

```
BYPASS_CTF{7h3_1mp05518l3_m4ch1n3_dr34m3d}
```
