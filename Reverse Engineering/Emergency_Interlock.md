# Emergency Interlock

Reverse Engineering, 100 points

## Challenge

A portable recorder found in the hospital basement captured the final activity of a safety interlock. The electrical lines were rewired after a fault, and some of the readings are incomplete. Patterns in the observed signals suggest the circuit was trying to preserve a message before it failed.

**Flag format:** `BYPASS_CTF{...}`

Handout: `Emergency_Interlock.vcd`, a logic analyzer export with the signals `clk`, `valid`, `reset`, `cal`, `module` and `line`. Two `$comment` blocks carry the rest: `CONTROL4` (JSON describing the encoding) and `NOTES4` (base64 with the encrypted pages).

## Analysis

Decoding the serial line in the VCD gives a token, and the token opens page 1 of a chain of 21 encrypted pages. Each of the first 20 pages is a puzzle whose answer is the key to the next page. Page 21 is the flag.

`CONTROL4` explains the line coding:

- Each module is sampled on one specified clock edge. Data on the other edge is noise.
- `reset=1` starts a word and sets the starting line level. `valid=1` with `reset=0` captures a bit.
- A word is eight data bits plus an even parity bit, sent differentially.
- Bit order and whether a toggle means 0 or 1 are unknown per module. Three known training words (150, 59, 208) settle both.

## Solution

### 1. Decode the trace

Replay the VCD, keep a snapshot at every clock edge, and collect words for each module from its own edge. Then try the four combinations of bit order and polarity against the training bytes. The data bytes of all modules, joined and written as hex, are the token.

```python
import json, re
txt = open('Emergency_Interlock.vcd').read()
ctl = json.loads(txt.split('$comment CONTROL4 ')[1].split(' $end')[0])
names, vals, snaps = {}, {}, []
for m in re.finditer(r'\$var wire \d+ (\S+) (\S+) \$end', txt): names[m[1]] = m[2]
body = re.sub(r'\$comment.*?\$end', ' ', txt.split('$enddefinitions $end', 1)[1], flags=re.S)
tok = iter(body.split())
prevclk = None
def flush():
    global prevclk
    c = vals.get('clk')
    if prevclk is not None and c != prevclk:
        snaps.append(('rising' if c == '1' else 'falling', dict(vals)))
    prevclk = c
for t in tok:
    if t[0] == '#': flush()
    elif t[0] in 'bB': vals[names[next(tok)]] = t[1:]
    elif t[0] in '01xz': vals[names[t[1:]]] = t[0]
flush()
data = b''
for mod in ctl['modules']:
    words = []; prev = None; cur = None
    for edge, v in snaps:
        if edge != mod['sampling_edge'] or int(v['module'], 2) != mod['module']: continue
        if v['reset'] == '1':
            prev = v['line']; cur = []; words.append((v['cal'], cur))
        elif v['valid'] == '1' and cur is not None:
            cur.append(int(v['line'] != prev)); prev = v['line']
    train = [w for c, w in words if c == '1']; real = [w for c, w in words if c == '0']
    def dec(w, order, x):
        bits = [x if t else 1 - x for t in w]
        assert len(bits) == 9 and sum(bits) % 2 == 0
        return sum(b << (i if order == 'lsb' else 7 - i) for i, b in enumerate(bits[:8]))
    fits = []
    for order in ('lsb', 'msb'):
        for x in (0, 1):
            try:
                if [dec(w, order, x) for w in train] == mod['training_bytes']: fits.append((order, x))
            except AssertionError: pass
    data += bytes(dec(w, *fits[0]) for w in real)
print(data.hex())
open('token.txt', 'w').write(data.hex())
```

### 2. Open the pages

The page key is `SHA256(answer || salt)`, the keystream is HMAC-SHA256 in counter mode, and the plaintext is zlib-compressed. The script below reads the token and then one answer per line from `answers.txt`, and writes every page it can open as `pageN.json`. Run it again after each solved puzzle.

```python
import json, re, base64, hashlib, hmac, zlib, struct
txt = open('Emergency_Interlock.vcd').read()
m = re.search(r'\$comment NOTES4 (\S+) \$end', txt)
body = json.loads(base64.b64decode(m[1]))
salt = bytes.fromhex(body['salt'])
answers = [open('token.txt').read().strip()]
try: answers += open('answers.txt').read().split('\n')
except FileNotFoundError: pass
for page, ans in zip(body['pages'], [a for a in answers if a]):
    n = page['number']; data = base64.b64decode(page['body'])
    key = hashlib.sha256(ans.encode() + salt).digest()
    ks = b''.join(hmac.new(key, struct.pack('>HI', n, i), hashlib.sha256).digest() for i in range(len(data)//32 + 1))
    pt = zlib.decompress(bytes(x ^ y for x, y in zip(data, ks)))
    assert hashlib.sha256(pt).hexdigest() == page['sha256']
    open(f'page{n}.json', 'wb').write(pt)
print('pages', len(body['pages']), 'opened up to', n)
```

A wrong answer fails to inflate or misses the page's SHA-256.

### 3. Work through the 20 puzzles

| Page | Puzzle | Approach |
|---|---|---|
| 1 | Two instruments share an integer affine model; many rows are false | Random 9-row solves, keep the model that matches the stated fault counts |
| 2 | Maze with keys, doors, switches and timed tiles | Priority-queue search over position, keys, doors, switches and time mod 5 |
| 3 | Canonical Huffman text with erased code lengths and two bit bursts | Try length assignments and burst positions, check CRC32 |
| 4 | 20-register VM with unknown opcodes | Try all 7! opcode maps against the traces, then run the program backwards |
| 5 | Finite-state encoder with some wrong outputs | Constraint propagation over the transition table, then decode |
| 6 | Nine-tap filter, rotated capture | Robust linear fit, try each rotation, check CRC32 |
| 7 | Reversible cellular automaton | Try all 256 rules and every rotation, then step back |
| 8 | VM with shuffled, masked instruction bytes | Majority vote for field order and masks, then as page 4 |
| 9 | 6x6 grid from damaged projections | Mixed-integer program that minimises the number of bad readings |
| 10 | 13x13 binary image with parity checks | GF(2) elimination, enumerate the free cells, check the checksum |
| 11 | Quadratic 8-bit permutation | Fit each output bit in algebraic normal form, invert the table |
| 12 | Rational function with 12 altered values | Linear system for an error-locating rational fit, then cancel the common factor |
| 13 | Labelled updates on five cells mod 65537 | Recover each label from pairs of probes, undo the program |
| 14 | 32-bit mixing with a common parity | Pair up output bits by correlation, solve the parity, invert |
| 15 | Four-byte instructions, 16 registers | Vote for slots and masks, try opcode maps, reverse with branching |
| 16 | Quadratic polynomial over F257 | Random subsets until few observations disagree |
| 17 | Six-channel chained affine cipher | Recover the bus permutation and matrix, unchain the blocks |
| 18 | Order-11 linear recurrence | Robust solve for the coefficients, extend the seed |
| 19 | Dual-tone audio alphabet | Build the tone codebook from training audio, search timing, check CRC32 |
| 20 | Affine operations over F65537 | Vote for each operation's parameters, undo the sequence |

Solvers for four of them follow. The other pages are described only by the table.

#### Page 2: maze

The search state is position, held keys, opened doors, switch bits and time modulo 5. Storing the path in the heap entry also gives the lexicographically first route among the fastest ones.

```python
import json,heapq
E=json.load(open('page2.json'))['evidence'][0]['json']; G=E['rows']
S=[(r,c) for r,row in enumerate(G) for c,ch in enumerate(row) if ch=='S'][0]
keys={ch for row in G for ch in row if ch in 'abc'}; doors={ch for row in G for ch in row if ch in 'ABC'}
K=sum(1<<'abc'.index(k) for k in keys); D=sum(1<<'ABC'.index(k) for k in doors)
q=[(0,'',S[0],S[1],0,0,0)]; seen=set()
while q:
    t,p,r,c,k,d,b=heapq.heappop(q)
    if G[r][c]=='X': print(t,len(p)); open('answers.txt','a').write(f'{t}|{p}\n'); break
    st=(r,c,k,d,b,t%5)
    if st in seen: continue
    seen.add(st)
    for m,dr,dc in (('D',1,0),('L',0,-1),('R',0,1),('U',-1,0),('W',0,0)):
        y,x=r+dr,c+dc; ch=G[y][x]; k2,d2,b2=k,d,b; nt=t+1
        if m!='W':
            if ch=='#': continue
            if ch=='~': nt=t+3
            if ch in 'abc': k2|=1<<'abc'.index(ch)
            if ch in 'ABC':
                i='ABC'.index(ch)
                if not d>>i&1:
                    if not k>>i&1: continue
                    d2|=1<<i
            if ch in '1234': b2^=1<<(int(ch)-1)
            if ch=='!' and b!=15: continue
            if ch=='%' and b&5!=5: continue
            if ch=='?' and nt%5 not in (0,1): continue
            if ch=='X' and not (k==K and d==D and b==15): continue
        if nt<=E['time_limit']: heapq.heappush(q,(nt,p+m,y,x,k2,d2,b2))
```

#### Page 4: VM with unknown opcodes

There are seven opcodes and seven operation names, so all 5040 maps can be tested against the calibration traces. The traces also export the registers in an unknown order, which is matched at the same time. The surviving map runs the real program in reverse.

```python
import json,itertools
E={e['name']:e['json'] for e in json.load(open('page4.json'))['evidence']}
C=E['calibration.json'];P=E['program.json']
N=['XOR','ADD','ROL','SWAP','MIX','MUL','XORMIX']
codes=sorted({i[0] for t in C['compound_traces'] for i in t['instructions']}|{i[0] for i in P['instructions']})
def run(s,ins,M,inv=False):
    for o,a,b in (reversed(ins) if inv else ins):
        n=M[o]
        if n in('SWAP','MIX','XORMIX'):
            if b>=20 or a==b: return False
        if n=='XOR': s[a]^=b
        elif n=='ADD': s[a]=(s[a]+(-b if inv else b))&255
        elif n=='ROL':
            k=(-b if inv else b)%8; s[a]=((s[a]<<k)|(s[a]>>(8-k)))&255 if k else s[a]
        elif n=='SWAP': s[a],s[b]=s[b],s[a]
        elif n=='MIX': s[a]=(s[a]+(-s[b] if inv else s[b]))&255
        elif n=='MUL': s[a]=(s[a]*(pow(b|1,-1,256) if inv else b|1))&255
        else: s[a]^=s[b]
    return True
sols=[]
for names in itertools.permutations(N):
    M=dict(zip(codes,names)); cand=[set(range(20)) for _ in range(20)]; ok=True
    for t in C['compound_traces']:
        s=list(bytes.fromhex(t['before']))
        if not run(s,t['instructions'],M): ok=False;break
        e=bytes.fromhex(t['exported_after'])
        for k in range(20):
            cand[k]={i for i in cand[k] if s[i]==e[k]}
            if not cand[k]: ok=False;break
        if not ok: break
    if not ok: continue
    def match(k,used,p):
        if k==20: yield p; return
        for i in cand[k]-used: yield from match(k+1,used|{i},p+[i])
    for p in itertools.islice(match(0,set(),[]),5):
        key=[x for x in P if x!='instructions'][0]
        e=bytes.fromhex(P[key]); s=[0]*20
        for k in range(20): s[p[k]]=e[k]
        if run(s,P['instructions'],M,True):
            sols.append(f"{bytes(s).hex()}|{','.join(map(str,p))}|"+','.join(f'{c}:{M[c]}' for c in codes))
print(len(sols))
if len(sols)==1: open('answers.txt','a').write(sols[0]+'\n')
```

#### Page 7: reversible cellular automaton

The automaton is second order: the next row is the previous row XOR a rule applied to the current one. That makes it reversible for every rule, so 256 rules times the row width is the whole search.

```python
import json
E=[e['json'] for e in json.load(open('page7.json'))['evidence']]
L=E[0];w=L['width'];M=(1<<w)-1
def rot(x,r): r%=w; return ((x<<r)|(x>>(w-r)))&M
def F(x,rule):
    l=rot(x,1);rr=rot(x,-1);o=0
    for i in range(8):
        if rule>>i&1:
            o|=(l if i&4 else l^M)&(x if i&2 else x^M)&(rr if i&1 else rr^M)
    return o
S=[]
for rule in range(256):
    for off in range(w):
        for c in L['calibration']:
            a,b=c['initial']
            for _ in range(c['steps']):a,b=b,a^F(b,rule)
            if [rot(a,off),rot(b,off)]!=c['exported']:break
        else:S.append((rule,off))
print(S)
rule,off=S[0]
a,b=[rot(x,-off) for x in L['exported_terminal']]
for _ in range(L['main_steps']): a,b=b^F(a,rule),a
open('answers.txt','a').write(f'{rule},{off},{a},{b}\n')
```

#### Page 17: chained affine cipher

The channel labels give the bus permutation by majority vote. Random 7-sample solves then find the 6x6 matrix and offset despite the bad samples, and each block is inverted and unchained from the one before it. The script prints the answer line.

```python
import json,sys,zlib,random
from collections import Counter
E={e['name']:e['json'] for e in json.load(open('page17.json'))['evidence']}
C=E['calibration.json'];K=E['capture.json'];p=C['modulus'];S=C['samples']
perm=Counter(tuple(l['canonical'].index(v) if v in l['canonical'] else -1 for v in l['exported']) for l in C['channel_labels']).most_common(2);print(perm,file=sys.stderr)
perm=perm[0][0]  # exported[i]=canonical[perm[i]]
can=lambda e:[e[perm.index(j)] for j in range(6)]
X=[s['stimulus']+[1] for s in S];Y=[can(s['exported']) for s in S]
def solve(A,B):
    M=[a+b for a,b in zip(A,B)];n=len(A)
    for c in range(n):
        k=next((i for i in range(c,n) if M[i][c]),None)
        if k is None:return None
        M[c],M[k]=M[k],M[c];v=pow(M[c][c],-1,p);M[c]=[z*v%p for z in M[c]]
        for i in range(n):
            if i!=c and M[i][c]:f=M[i][c];M[i]=[(u-f*w)%p for u,w in zip(M[i],M[c])]
    return [r[n:] for r in M]
ap=lambda W,x:[sum(a*W[i][j] for i,a in enumerate(x))%p for j in range(6)]
random.seed(1);best=(0,)
for _ in range(3000):
    s=random.sample(range(len(S)),7);W=solve([X[i] for i in s],[Y[i] for i in s])
    if W: best=max(best,(sum(ap(W,x)==y for x,y in zip(X,Y)),W))
W=best[1];bad=sorted(s['id'] for s,x,y in zip(S,X,Y) if ap(W,x)!=y);print(best[0],len(bad),file=sys.stderr)
A=[[W[i][j] for i in range(6)] for j in range(6)]
prev=K['initial_feedback'];o=[]
for b in K['blocks']:
    y=can(b);x=solve(A,[[(y[j]-W[6][j])%p] for j in range(6)])
    o+=[(x[i][0]-prev[i])%p for i in range(6)];prev=y
t=''.join(K['alphabet'][i] for i in o);assert zlib.crc32(t.encode())==K['crc32'],t
print(t+'|'+','.join(bad))
```

With the answer to page 20, page 21 opens. It contains only the flag.

## Flag

```
BYPASS_CTF{0n3_m0r3_h34r78347}
```
