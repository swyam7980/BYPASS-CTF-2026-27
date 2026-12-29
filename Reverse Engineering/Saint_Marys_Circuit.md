# Saint Mary's Circuit

Reverse Engineering, 150 points

## Challenge

A signal recorder found beneath Saint Mary’s Hospital captured the last activity of an unfamiliar research circuit. The laboratory equipment was damaged during the evacuation, and several signal lines appear to have changed their behavior. The surviving trace includes repeated activity and readings from before the failure. Within those observations, the circuit may have preserved the results of its final operation.

**Flag format:** `BYPASS_CTF{...}`

Handout: `Saint_Marys_Circuit.vcd`, a logic analyzer export. Its `CONFIG9` comment describes the encoding and its `SEALED9` comment holds the encrypted next stage.

## Analysis

The first trace yields a token, the token decrypts a second trace, and the second trace carries 21 encrypted records. Records 1 to 20 hold two puzzles each, and both answers together are the key to the next record.

Both traces hide their data behind rewired bus lines, which matches the "changed their behavior" line in the description. Calibration samples in each trace are enough to undo the wiring.

## Solution

### 1. First trace

Each module is handled separately:

1. Keep only samples on the module's active edge with `valid=1`. Everything else is unrelated data.
2. Use the training words to recover the 12-bit wire permutation and XOR mask. The first training word gives the mask, and each of the next twelve gives one wire.
3. Convert the Gray-coded index back to a sequence number and sort.
4. Correct each Hamming(12,8) word (at most one bad bit) and take the data byte.
5. Undo the running XOR between consecutive bytes.

The bytes of all modules, joined and written as hex, are the token.

```python
import json, re, base64
t = open('Saint_Marys_Circuit.vcd').read()
cfg = json.loads(t.split('$comment CONFIG9 ', 1)[1].split(' $end', 1)[0])
names, vals, snaps = {}, {}, []
for m in re.finditer(r'\$var wire \d+ (\S+) (\S+) \$end', t): names[m[1]] = m[2]
body = re.sub(r'\$comment.*?\$end', ' ', t.split('$enddefinitions $end', 1)[1], flags=re.S)
it = iter(body.split()); prev = None
def flush():
    global prev
    c = vals.get('clk')
    if prev is not None and c != prev: snaps.append(('rising' if c == '1' else 'falling', dict(vals)))
    prev = c
for x in it:
    if x[0] == '#': flush()
    elif x[0] in 'bB': vals[names[next(it)]] = x[1:]
    elif x[0] in '01xz': vals[names[x[1:]]] = x[0]
flush()
out = b''
for mod in cfg['modules']:
    rows = [v for e, v in snaps if e == mod['active_edge'] and v['valid'] == '1' and int(v['module'], 2) == mod['module']]
    train = [int(v['bus'], 2) for v in rows if v['cal'] == '1']; data = [v for v in rows if v['cal'] == '0']
    tw = mod['training_words']; assert len(train) == len(tw)
    mask = train[0]; perm = [next(w for w in range(12) if (train[1 + i] ^ mask) == 1 << w) for i in range(12)]
    wire = lambda w: mask ^ sum(1 << perm[i] for i in range(12) if w >> i & 1)
    assert [wire(w) for w in tw] == train, mod['module']
    items = {}
    for v in data:
        g = int(v['index'], 2); s = g
        for sh in (1, 2, 4): s ^= s >> sh
        raw = int(v['bus'], 2) ^ mask
        w = sum(1 << i for i in range(12) if raw >> perm[i] & 1)
        syn = 0
        for p in range(1, 13):
            if w >> (p - 1) & 1: syn ^= p
        if syn: assert syn <= 12; w ^= 1 << (syn - 1)
        byte = sum((w >> (p - 1) & 1) << k for k, p in enumerate([3,5,6,7,9,10,11,12]))
        k = (s - mod['start_sequence']) % 256
        assert items.setdefault(k, byte) == byte, 'conflict'
    assert sorted(items) == list(range(mod['data_count'])), sorted(items)
    last = 0
    for k in sorted(items):
        last ^= items[k]; out += bytes([last])
print(out.hex()); open('token.txt', 'w').write(out.hex())
```

### 2. Decrypt the second trace

`SEALED9` is base64 ciphertext, and the `archive` entry of `CONFIG9` gives the scheme:

- the key is `SHA256(token)`
- the stream is `HMAC-SHA256(key, nonce || uint32 big-endian counter starting at zero)`, concatenated and truncated
- XOR the ciphertext with the stream, then inflate with zlib

The nonce, output size and SHA-256 are in the same entry. The result is another VCD, called `stage2.vcd` below. No script for this step is included.

### 3. Second trace

Sample the rising `CLK` edges and sort them by `MODE`:

- Mode 0 gives pairs of known and physical bytes. They reveal the 8-bit permutation and inversions, with a few faulty bits tolerated.
- Mode 1 gives the dispatch string through the same bus, checked by CRC32.
- Mode 2 gives the archive as 256-bit words, split into 21 length-prefixed records.

```python
import json, re, zlib, collections, struct
s = open('stage2.vcd').read()
cfg = json.loads(re.search(r'\$comment\s+CONTROL\s+(\{.*?\})\s*\$end', s, re.S)[1])
names = {m[1]: m[2] for m in re.finditer(r'\$var wire \d+ (\S+) (\S+) \$end', s)}
body = re.sub(r'\$comment.*?\$end', ' ', s.split('$enddefinitions $end', 1)[1], flags=re.S)
it = iter(body.split()); vals = {}; prev = None; S = []
def flush():
    global prev
    c = vals.get('CLK')
    if prev == '0' and c == '1': S.append(dict(vals))
    prev = c
for x in it:
    if x[0] == '#': flush()
    elif x[0] in 'bB': vals[names[next(it)]] = x[1:]
    elif x[0] in '01xz': vals[names[x[1:]]] = x[0]
flush()
by = collections.defaultdict(list)
for v in S: by[int(v['MODE'], 2)].append(v)
pairs = [(int(v['REF'], 2), int(v['BUS'], 2)) for v in by[0]]
# physical bit j carries logical bit i, possibly inverted; tolerate a few faulty probe bits
wiring = []
for j in range(8):
    best = sorted((min(e, len(pairs) - e), i, int(e > len(pairs) / 2)) for i in range(8)
                  for e in [sum(((p >> j) ^ (r >> i)) & 1 for r, p in pairs)])
    wiring.append(best[0]); 
print({k: len(v) for k, v in by.items()}, [w[0] for w in wiring], sorted(w[1] for w in wiring))
dec = lambda p: sum((((p >> j) & 1) ^ inv) << i for j, (_, i, inv) in enumerate(wiring))
disp = bytes(dec(int(v['BUS'], 2)) for v in by[1])
print(len(disp), disp, zlib.crc32(disp[:cfg['anchor_bytes']]) == cfg['anchor_crc32'])
arc = b''.join(int(v['ARCHIVE'], 2).to_bytes(32, 'big') for v in by[2])[:cfg['archive_bytes']]
rec = []; i = 0
while i < len(arc):
    n = struct.unpack('>I', arc[i:i+4])[0]; rec.append(arc[i+4:i+4+n]); i += 4 + n
print('records', len(rec), [len(r) for r in rec])
open('dispatch.bin', 'wb').write(disp[:cfg['anchor_bytes']]); open('records.bin', 'wb').write(arc)
```

Records are encrypted with SHAKE-256 over `QC`, the record number and the previous answers. For record 1 that is the dispatch string, and after that the previous record's two answers joined by a newline. Save this as `rec.py`. It keeps the answers in `rec_answers.txt`, two lines per record.

```python
import hashlib, struct, zlib, json, sys
disp = open('dispatch.bin','rb').read().decode()
a = open('records.bin','rb').read(); recs=[]; i=0
while i < len(a):
    n = struct.unpack('>I', a[i:i+4])[0]; recs.append(a[i+4:i+4+n]); i += 4+n
def open_rec(n, prev):
    c = recs[n-1]; ks = hashlib.shake_256(b'QC' + struct.pack('>I', n) + prev.encode()).digest(len(c))
    return zlib.decompress(bytes(x ^ y for x, y in zip(c, ks)))
def parse(p):
    assert p[:4] == b'FWR3'; i = 4; out = []
    while i < len(p):
        tag = p[i:i+4]; n = struct.unpack('>I', p[i+4:i+8])[0]; body = p[i+8:i+8+n]; i += 8+n
        if tag == b'SPEC': out.append([body.decode(), None])
        else:
            j = json.loads(body)
            out[-1][1] = {e['name']: e.get('json', e) for e in j} if isinstance(j, list) else j
    return out
def load():
    try: ans = [l for l in open('rec_answers.txt').read().split('\n') if l]
    except FileNotFoundError: ans = []
    n = 1 + len(ans) // 2; ans = ans[-2:]
    return n, parse(open_rec(n, '\n'.join(ans) if ans else disp))
```

The solvers below also use a few shared functions, saved as `lib.py`. `commit` tries candidate answers against the next record and stores the pair that opens it.

```python
import random
def par(v): return bin(v).count('1') & 1
def solve_p(M,W,p):
    M=[list(r) for r in M]; row=0
    for c in range(W):
        k=next((k for k in range(row,len(M)) if M[k][c]%p),None)
        if k is None: return None
        M[row],M[k]=M[k],M[row]; iv=pow(M[row][c],-1,p); M[row]=[v*iv%p for v in M[row]]
        for q in range(len(M)):
            if q!=row and M[q][c]: f=M[q][c]; M[q]=[(a-f*b)%p for a,b in zip(M[q],M[row])]
        row+=1
    if any(M[k][W]%p for k in range(W,len(M))): return None
    return [M[k][W] for k in range(W)]
def commit(n, A1, A2):
    """try candidate answers against next record"""
    from rec import open_rec
    import zlib
    for a in A1:
        for b in A2:
            try: open_rec(n+1, a+'\n'+b)
            except zlib.error: continue
            open('rec_answers.txt','a',newline='\r\n').write(a+'\n'+b+'\n'); print('OK',a,b); return
    print('FAIL',A1,A2); raise SystemExit(1)
```

### 4. The records

| Record | First puzzle | Second puzzle |
|---|---|---|
| 1 | Postfix calculator with unknown operators | Filter with a rotated capture |
| 2 | 20-register VM | Input/output automaton, inverted from its probe table |
| 3 | 16-bit VM | 20-bit affine map over GF(2) |
| 4 | 32-bit affine map over GF(2) | Modular comparison machine with four unknown opcodes |
| 5 | Hamming(7,4) with shuffled bit planes | Cheapest hidden-state path |
| 6 | Reversible square updates | Six-channel affine map mod 257 |
| 7 | Chained cipher mod 251 with a repeating key | Labelled updates on five cells |
| 8 | Reversible cellular automaton | Six-channel chained affine cipher |
| 9 | Seven lanes, one erased, with XOR parity | Four-byte instruction machine |
| 10 | Huffman text with erased lengths and bit bursts | Driven linear recurrence, run backwards from its end state |
| 11 | Rational function with altered values | Order-11 linear recurrence |
| 12 | Convolutional code, Viterbi decoding | Sensor model with clock shifts, gain and bias |
| 13 | 17-element circular convolution | 32-bit permutation with inversion |
| 14 | Maze with a time limit | 13x13 parity image |
| 15 | 6x6 grid from damaged projections | Two polynomials with unordered shares |
| 16 | Quadratic 8-bit permutation | Affine operations on one cell |
| 17 | Affine map over GF(2^8) | Phase network with false readings |
| 18 | Stateful cipher mod 257 | Dual-tone audio alphabet |
| 19 | Hidden network from neighbour sums | Finite-state encoder |
| 20 | Unknown prime, then unordered shares | VM with packed instructions |

Three records are shown in full. The rest are covered only by the table.

#### Record 7

The first puzzle is a chained cipher mod 251. For each key length and chaining factor, every probe byte votes for its key byte, and the combination with the fewest outvoted bytes wins. The second recovers what each labelled operation does to five cells from pairs of probes, then undoes the program.

```python
import hashlib, collections
from rec import *
n,puz=load(); H=lambda s:hashlib.sha256(s.encode()).hexdigest()
D=puz[0][1]['observations.json']; q=251; best=(10**9,)
C=collections.Counter
for P in range(5,11):
    for a in range(q):
        t=[C() for _ in range(P)]; tot=0
        for m,c in D['probes']:
            for i in range(1,len(m)): t[i%P][(c[i]-m[i]-a*c[i-1])%q]+=1; tot+=1
        k=[x.most_common(1)[0] for x in t]; bad=tot-sum(v for _,v in k)
        if bad<best[0]: best=(bad,P,a,[v for v,_ in k])
bad,P,a,k=best; print(best)
s0=C((c[0]-m[0])%q for m,c in D['probes']).most_common(1)[0][0]
T=D['target']; a1=bytes([(T[0]-s0)%q]+[(T[i]-k[i%P]-a*T[i-1])%q for i in range(1,len(T))]).decode()
print(a1,H(a1)==D['answer_sha256'])
D=puz[1][1]['observations.json']; p=D['p']; op={}
for L in sorted({x[0] for x in D['probes']}):
    S=[(x,y) for l,x,y in D['probes'] if l==L]; b=(-1,)
    for i in range(5):
        for j in range(5):
            if i==j: continue
            pts=[(x[j],(y[i]-x[i])%p) for x,y in S]
            for u in range(len(S)):
                for v in range(u):
                    dx=pts[u][0]-pts[v][0]
                    if dx%p==0: continue
                    A=(pts[u][1]-pts[v][1])*pow(dx,-1,p)%p; B=(pts[u][1]-A*pts[u][0])%p
                    if not A: continue
                    g=sum(all(y[z]==((x[z]+A*x[j]+B)%p if z==i else x[z]) for z in range(5)) for x,y in S)
                    b=max(b,(g,len(S),i,j,A,B))
    op[L]=b
print(op)
r=list(D['terminal'])
for L in reversed(D['program']): _,_,i,j,A,B=op[L]; r[i]=(r[i]-A*r[j]-B)%p
a2=','.join(map(str,r)); print(a2,H(a2)==D['answer_sha256'])
assert H(a1)==puz[0][1]['observations.json']['answer_sha256'] and H(a2)==D['answer_sha256']
open('rec_answers.txt','a',newline='\r\n').write(a1+'\n'+a2+'\n')
```

#### Record 8

A reversible cellular automaton with a rotated export, solved by trying all 256 rules and every rotation, followed by a six-channel affine cipher. The rule and rotation could each be written in two conventions, so all combinations go to `commit`.

```python
import itertools, zlib, random, collections
from rec import *
from lib import *
n,puz=load()
D=puz[0][1]['loom.json']; W=D['width']; M=(1<<W)-1
rol=lambda x,r:((x<<r)|(x>>(W-r)))&M if r else x
def F(x,rule):
    l=rol(x,1); r=rol(x,W-1); o=0   # left neighbour = lower index
    for k in range(8):
        if rule>>k&1: o|=(l if k&4 else ~l)&(x if k&2 else ~x)&(r if k&1 else ~r)
    return o&M
A1=[]
def ok(rule,rot,C):
    for c in C:
        a,b=c['initial']
        for _ in range(c['steps']): a,b=b,a^F(b,rule)
        if [rol(a,rot),rol(b,rot)]!=c['exported']: return False
    return True
C=sorted(D['calibration'],key=lambda c:c['steps'])
for rule in range(256):
    a,b=C[0]['initial']
    for _ in range(C[0]['steps']): a,b=b,a^F(b,rule)
    for rot in range(W):
        if [rol(a,rot),rol(b,rot)]==C[0]['exported'] and ok(rule,rot,C):
            a2,b2=[rol(v,(W-rot)%W) for v in D['exported_terminal']]
            for _ in range(D['main_steps']): a2,b2=b2^F(a2,rule),a2
            mr=sum((rule>>k&1)<<((k&2)|(k>>2)|((k&1)<<2)) for k in range(8))
            for R in (rule,mr):
                for o in (rot,(W-rot)%W): A1.append(f'{R},{o},{a2},{b2}')
print(A1)
D=puz[1][1]['calibration.json']; p=D['modulus']; E=puz[1][1]['capture.json']
best=max((sum(sum(l['exported'][j]==l['canonical'][q[j]] for j in range(6)) for l in D['channel_labels']),q) for q in itertools.permutations(range(6)))
print(best); q=best[1]
can=lambda e:[e[q.index(i)] for i in range(6)]
S=[(s['stimulus'],can(s['exported']),s['id']) for s in D['samples']]
while True:
    t=random.sample(S,7); rows=[solve_p([x+[1,y[b]] for x,y,_ in t],7,p) for b in range(6)]
    if None in rows: continue
    bad=[i for x,y,i in S if any((sum(a*b for a,b in zip(r,x+[1]))-v)%p for r,v in zip(rows,y))]
    if len(bad)<=9: break
print(bad); fb=E['initial_feedback']; out=[]
for e in E['blocks']:
    y=can(e); x=solve_p([rows[b][:6]+[(y[b]-rows[b][6])%p] for b in range(6)],6,p)
    out+=[(a-b)%p for a,b in zip(x,fb)]; fb=y
s=''.join(E['alphabet'][v] for v in out); print(s,zlib.crc32(s.encode())==E['crc32'])
cands=[s[:k] for k in range(len(s),0,-1) if zlib.crc32(s[:k].encode())==E['crc32']] or [s]
commit(n,A1,[c+'|'+','.join(sorted(bad)) for c in cands])
```

#### Record 12

The generator masks of a convolutional code are found by scoring all 31 masks and both polarities against the training data. A Viterbi pass then decodes the capture. The second puzzle runs a motion model backwards for each divisor and final velocity, and votes on the sensor bias.

```python
import zlib, collections
from rec import *
from lib import *
n,puz=load()
Cp=puz[0][1]['capture.json']; K=puz[0][1]['known-experiments.json']
pr=[]
for ch in range(3):
    b=[]
    for m in range(1,32):
        e=t=0
        for T in K['training']:
            h=0
            for i,c in enumerate(T['input']):
                x=h<<1|int(c); h=x&15; e+=par(x&m)!=int(T['output'][3*i+ch]); t+=1
        b+=[(e,m,0),(t-e,m,1)]
    b.sort(); print(b[:2],t); pr.append(b[0])
enc=[sum((par(x&m)^q)<<c for c,(_,m,q) in enumerate(pr)) for x in range(32)]
bits=Cp['encoded']; N=len(bits)//3
cost={0:0}; back=[]
for i in range(N):
    o=sum(int(bits[3*i+c])<<c for c in range(3)); nc={}; bk={}
    for s,c in cost.items():
        for b in ((0,1) if i<N-Cp['tail_bits'] else (0,)):
            x=s<<1|b; v=c+bin(enc[x]^o).count('1'); t=x&15
            if t not in nc or v<nc[t]: nc[t]=v; bk[t]=(s,b)
    cost=nc; back.append(bk)
s=0; out=[]
for bk in reversed(back): s,b=bk[s]; out.append(b)
out=out[::-1][:N-Cp['tail_bits']]
raw=bytes(int(''.join(map(str,out[i:i+8])),2) for i in range(0,len(out),8))
print(cost[0],raw,len(raw),zlib.crc32(raw[:-4])==int.from_bytes(raw[-4:],'big'))
a1=raw[:-4].decode()+'|'+','.join(str(m) for _,m,_ in pr)+'|'+''.join(str(q) for *_,q in pr)
D=puz[1][1]['sensor.json']; print({k:v for k,v in D.items() if k not in('impulses','readings')})
I=D['impulses']; R=D['readings']; rg=lambda k:range(D[k][0],D[k][1]+1); inb=lambda v,k:D[k][0]<=v<=D[k][1]
res=[]
for d in rg('divisors'):
    for fv in rg('final_velocity_bounds'):
        x,v=D['final_position'],fv; X=[x]
        for t in range(len(I)-1,-1,-1):
            x-=v; v=v-I[t]+x//d; X.append(x)
            if abs(x)>10**7: break
        else:
            if not(inb(x,'initial_x_bounds') and inb(v,'initial_v_bounds')): continue
            X=X[::-1]
            for off in (1,0):
                for k in rg('clock_shifts'):
                    for g in D['gain_options']:
                        z=[(r['tick'],r['sensor']-g*X[r['tick']+k+off] if 0<=r['tick']+k+off<len(X) else None) for r in R]
                        (b,c),=collections.Counter(q for _,q in z if q is not None).most_common(1)
                        if c>=len(R)-D['corrupt_count'] and inb(b,'bias_bounds'):
                            res.append(f'{x},{v},{d},{fv},{k},{g},{b}|'+','.join(map(str,sorted(t for t,q in z if q!=b))))
print(res)
commit(n,[a1],res)
```

The two answers to record 20 open record 21.

## Flag

The text of record 21 is not reproduced here, so this writeup does not state the flag. The configuration of the second trace describes the last record as `"terminal":"UTF-8 flag"`.
