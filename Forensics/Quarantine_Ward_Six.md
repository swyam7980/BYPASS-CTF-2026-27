# Quarantine Ward Six

Forensics, 100 points

## Challenge

FEDRA personnel abandoned a records terminal when Ward Six was sealed. Some versions of the medical register contradict each other, and a few entries appear to have been rewritten during the evacuation. The last committed record may explain what happened to the patients before the doors were permanently closed.

**Flag format:** `BYPASS_CTF{...}`

Handout: `Quarantine_Ward_Six.sqlite`, with the tables `note`, `patient` (589 revision rows), `commits` (31 rows) and `sealed_notes`.

## Analysis

The `patient` table is a revision history with false branches. Each row has a state hash before and after the change, a JSON patch and a CRC32. The `commits` table gives the final state hash for each of the 31 patients, so the real history is found by walking backwards from there. Rows that fail the CRC or do not connect to a committed hash are decoys.

The hash of the rebuilt register opens the first of 22 sealed notes. Notes 1 to 21 are puzzles, each one keyed by the previous answer, and note 22 is the flag.

## Solution

### 1. Rebuild the register and open the notes

The walk starts at each committed hash and follows rows whose `after` value matches. It ends at a `base` row whose previous hash is all zeros, and every step is confirmed by hashing the resulting cells. The token is the SHA-256 of the sorted list of patient IDs and final cells, as compact JSON.

Each note is encrypted with HMAC-SHA256 in counter mode under `SHA256(answer || salt)` and compressed with zlib. The script reads one answer per line from `answers.txt` (start with an empty file) and writes each note it can open as `pageN.json`.

```python
import sqlite3, json, hashlib, hmac, zlib, base64, struct
c = sqlite3.connect('file:Quarantine_Ward_Six.sqlite?mode=ro&immutable=1', uri=True)
H = lambda x: hashlib.sha256(json.dumps(x, separators=(',', ':')).encode()).hexdigest()
Z = '0' * 64
rec = list(c.execute('select id,generation,before,after,patch,crc from patient'))
def walk(pid, after):
    for _, g, b, a, p, crc in (r for r in rec if r[0] == pid and r[3] == after):
        if zlib.crc32(p.encode()) != crc: continue
        op = json.loads(p)
        if op[0] == 'base':
            if b == Z and H(op[1]) == a: yield op[1]
        else:
            for cells in walk(pid, b):
                n = list(cells); n[op[1]] += op[2]
                if H(n) == a: yield n
final = []
for pid, term in c.execute('select * from commits'):
    sols = list(walk(pid, term))
    assert sols and all(s == sols[0] for s in sols), (pid, len(sols))
    final.append([pid, sols[0]])
ans = H(sorted(final))
print('token', ans)
body = json.loads(c.execute('select body from sealed_notes').fetchone()[0])
salt = bytes.fromhex(body['salt'])
for page in body['pages']:
    n = page['number']; data = base64.b64decode(page['body'])
    key = hashlib.sha256(ans.encode() + salt).digest()
    ks = b''; i = 0
    while len(ks) < len(data):
        ks += hmac.new(key, struct.pack('>HI', n, i), hashlib.sha256).digest(); i += 1
    pt = zlib.decompress(bytes(x ^ y for x, y in zip(data, ks)))
    print('--- page', n, {k: v for k, v in page.items() if k != 'body'})
    open(f'page{n}.json','wb').write(pt)
    assert hashlib.sha256(pt).hexdigest()==page['sha256']
    answers=[l.rstrip('\n') for l in open('answers.txt')]
    if n>len(answers): break
    ans=answers[n-1]
```

### 2. Solve the 21 puzzles

| Note | Puzzle |
|---|---|
| 1 | Reconcile two payment exports with clock offsets, list the accounts that do not balance |
| 2 | Pair journal halves from two media by time and hash, follow the parent chain |
| 3 | Invert run-length, move-to-front and Burrows-Wheeler coding, then chain the blocks by CRC |
| 4 | Learn a prefix-free alphabet from three-symbol examples |
| 5 | Order 24 events from precedence rules and positional sums |
| 6 | Restore inscriptions from nine damaged copies each, using CRC32 |
| 7 | Schedule five jobs on shared machines |
| 8 | Seat ten people from distance, order and parity facts |
| 9 | Decode an arithmetic-coded message from its rational tag |
| 10 | Recover a homography with false observations, locate a photograph |
| 11 | Fit quadratic clocks with false tie points, invert the target ticks |
| 12 | Order stations from signed offsets with six false constraints |
| 13 | Join rotated 16-cell fragments of a 101-cell ring |
| 14 | Rebuild stripes from anonymous shards with a parity lane |
| 15 | Replay a file journal with checkpoints and rollbacks |
| 16 | Undo a byte-lane permutation with masks |
| 17 | Order chained binary frames by CRC32 |
| 18 | Invert a chained affine byte cipher |
| 19 | Follow parent digests through scanned records |
| 20 | Recover polynomial blocks over F257 with two lanes erased |
| 21 | Combine five damaged replicas per row, using CRC32 |

Solvers for four of them follow. Each reads its `pageN.json` and prints the answer. The other notes are described only by the table.

#### Note 3: run-length, move-to-front, Burrows-Wheeler

The witnesses give the initial move-to-front table by majority vote. Each block is decoded and tried at every rotation until its CRC32 matches. The blocks are then chained backwards from the terminal CRC, since each one carries the low byte of its parent's.

```python
import json,base64,zlib,hashlib,collections,sys
d=json.load(open('page3.json'));E={e['name']:e for e in d['evidence']}
T=[0]*95
for w in E['codec-calibration.json']['json']['witnesses']: T[w['index']]=collections.Counter(w['observations']).most_common(1)[0][0]
assert sorted(T)==list(range(32,127))
C=collections.defaultdict(set)
for n,e in E.items():
    if not n.startswith('weaves/'): continue
    b=base64.b64decode(e['base64']);crc=int.from_bytes(b[:4],'big');size=int.from_bytes(b[4:6],'big');par=b[6];r=b[7:]
    t=T[:];L=[]
    if len(r)%2 or any(r[i]==0 or r[i+1]>94 for i in range(0,len(r),2)): continue
    for i in range(0,len(r),2):
        for _ in range(r[i]): c=t.pop(r[i+1]);t.insert(0,c);L.append(c)
    if len(L)!=size: continue
    o=sorted(range(size),key=lambda i:L[i])
    for s in range(size):
        x=s;out=[]
        for _ in range(size): x=o[x];out.append(L[x])
        p=bytes(out)
        if zlib.crc32(p)==crc and p[2:3]==b'|': C[int(p[:2])].add((p,crc,par))
print({k:[(hex(c),hex(q)) for _,c,q in v] for k,v in sorted(C.items())},file=sys.stderr)
card=E['archive-card.json']['json'];N=card['parts']
def go(i,crc,acc):
    if i<0:
        m=b''.join(p[3:] for p in acc);f=b''.join(acc)
        if card['archive_sha256'] in (hashlib.sha256(m).hexdigest(),hashlib.sha256(f).hexdigest()): print(m.decode())
        else: print('hash mismatch',m,file=sys.stderr)
        return
    for p,c,q in C[i]:
        if (c==crc if i==N-1 else c&255==crc): go(i-1,q,[p]+acc)
go(N-1,card['terminal_crc32'],[])
```

#### Note 10: homography with false observations

Four control points determine a homography. Exact fractions avoid rounding trouble, and random samples are drawn until all but five points agree. The photograph's position is then looked up on the 11x11 grid.

```python
import json,random,hashlib
from fractions import Fraction as F
E=json.load(open('page10.json'))['evidence'][0]['json'];K=[(x,y,F(u),F(v)) for x,y,u,v in E['control']];random.seed(1)
def solve(M):
    n=len(M)
    for i in range(n):
        p=next((r for r in range(i,n) if M[r][i]),None)
        if p is None: return
        M[i],M[p]=M[p],M[i];q=M[i][i];M[i]=[a/q for a in M[i]]
        for r in range(n):
            if r!=i and M[r][i]: f=M[r][i];M[r]=[a-f*b for a,b in zip(M[r],M[i])]
    return [r[-1] for r in M]
def ap(h,x,y):
    w=h[6]*x+h[7]*y+101
    return ((h[0]*x+h[1]*y+h[2])/w,(h[3]*x+h[4]*y+h[5])/w) if w else None
while 1:
    M=[]
    for x,y,u,v in random.sample(K,4):
        M+=[[F(t) for t in (x,y,1,0,0,0,-u*x,-u*y,101*u)],[F(t) for t in (0,0,0,x,y,1,-v*x,-v*y,101*v)]]
    h=solve(M)
    if h and sum(ap(h,x,y)==(u,v) for x,y,u,v in K)>=len(K)-5: break
t=tuple(map(F,E['photograph']))
s=[f'{x},{y}' for x in range(1,12) for y in range(1,12) if ap(h,x,y)==t]
assert len(s)==1 and hashlib.sha256(s[0].encode()).hexdigest()==E['answer_sha256'],(s,h)
print(s[0])
```

#### Note 13: ring fragments

The rotation direction is not known, so both signs are tried. A wrong sign produces conflicting cells.

```python
import json,hashlib,itertools
E=json.load(open('page13.json'))['evidence'][0]['json']
for sg in (1,-1):
    S={};ok=True
    for st,r,f in E['records']:
        r=r*sg%len(f);g=f[-r:]+f[:-r] if r else f   # undo left rotation
        for i,x in enumerate(g): ok&=S.setdefault((st+i)%101,x)==x
    if not ok: continue
    r=','.join(str(S.get(i)) for i in E['indices'])
    if hashlib.sha256(r.encode()).hexdigest()==E['answer_sha256']: print(r);break
else: raise SystemExit('fail')
```

#### Note 18: chained affine cipher

There are only 128 x 256 affine byte maps. The best match on the calibration pairs is inverted and unchained. The answer is a 48-character slice of the recovered archive.

```python
import json,base64,hashlib
E={e['name']:e for e in json.load(open('page18.json'))['evidence']};K=E['card.json']['json'];d=base64.b64decode(E['capture.bin']['base64'])
n,a,b=max((sum((a*x+b)%256==y for x,y in K['calibration']),a,b) for a in range(1,256,2) for b in range(256))
assert n>=len(K['calibration'])-K['faults']
v=pow(a,-1,256);p=K['initial_feedback'];o=bytearray()
for c in d: o.append((c-b)*v%256^p);p=c
o=bytes(o[:K['size']]);assert hashlib.sha256(o).hexdigest()==K['archive_sha256']
print(o[256:304].decode())
```

The answer to note 21 opens note 22, which contains the flag.

## Flag

```
BYPASS_CTF{7h3_d00r5_cl053d_47_d4wn}
```
