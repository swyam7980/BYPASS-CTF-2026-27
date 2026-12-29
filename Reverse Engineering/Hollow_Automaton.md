# Hollow Automaton

Category: Reverse Engineering | Points: 200

## Challenge

An abandoned FEDRA controller still holds the remnants of its final operation. Its operator disappeared before the system could be shut down.

**Flag format:** `BYPASS_CTF{...}`

The handout is `Hollow_Automaton.cvm`, a custom binary container with the magic `CVM3`.

## Container format

The file is a set of sections with a four-byte tag and a u32be length:

| Section | Size | Content |
|---|---|---|
| `HEAD` | 383 | text description of the machine |
| `ASMB` | 288 | 48 instruction samples, logical form next to physical form |
| `TRCE` | 17,165 | 100 execution traces |
| `PROG` | 19,500 | the program, 6,500 encoded instructions |
| `TERM` | 80 | the exported final state |
| `ARCI` | 418 | JSON that describes the archive |
| `ARCV` | 1,614,328 | 55 encrypted records |

The machine has 80 byte cells and seven operations: XOR, ADD, ROL, SWAP, MIX, MUL and XORMIX. All of them are reversible, so the exported final state can be run back to the initial frame:

```
CV | length:u8 | data | crc32be | padding
```

The `data` field is the key to record 1. Each archive record is zlib data XORed with a keystream that depends on the previous record's two answers:

```
keystream = SHAKE256("HA" || sequence as u32be || previous answers)
```

## Solution

### 1. Split the container and the traces

Each trace is a count `n`, the 80-byte start state, `n` three-byte instructions and the 80-byte exported state.

```python
import struct, zlib, hashlib, json, itertools
from collections import Counter, defaultdict
d = open('Hollow_Automaton.cvm', 'rb').read()
i = 4
S = []
while i < len(d):
    t = d[i:i + 4]
    n = struct.unpack('>I', d[i + 4:i + 8])[0]
    S.append((t, d[i + 8:i + 8 + n]))
    i += 8 + n
D = dict(S)
P = D[b'PROG']
T = D[b'TRCE']
i = 0
c = []
while i < len(T):
    n = T[i]
    c.append((T[i + 1:i + 81], T[i + 81:i + 81 + 3 * n], T[i + 81 + 3 * n:i + 161 + 3 * n]))
    i += 161 + 3 * n
```

### 2. Emulate the instructions

A physical instruction stores its three bytes in reverse order (operand, destination, opcode), each with its own XOR mask: `0x9f`, `0xa3` and `0x5c`. The masks come from comparing the logical and physical forms in `ASMB`. A few samples there are inconsistent (the opcode mask fits 47 of 48, the operand masks 46 each), so take the majority. Opcode numbers do not follow the order in which the header lists the operations, hence the lookup table.

```python
OP = [2, 1, 5, 4, 0, 6, 3]

def run(s, p):
    s = list(s)
    for k in range(0, len(p), 3):
        y, x, o = (p[k] ^ 159, p[k + 1] ^ 163, OP[p[k + 2] ^ 92])
        if o == 0:
            s[x] ^= y
        elif o == 1:
            s[x] = s[x] + y & 255
        elif o == 2:
            r = y & 7
            s[x] = (s[x] << r | s[x] >> 8 - r) & 255
        elif o == 3:
            s[x], s[y] = (s[y], s[x])
        elif o == 4:
            s[x] = s[x] + s[y] & 255
        elif o == 5:
            s[x] = s[x] * (2 * y + 1) & 255
        elif o == 6:
            s[x] ^= s[y]
    return s
E = [(run(b, p), e) for b, p, e in c]
```

### 3. Learn the export layout

The exported state is not the raw cell array. Compare every exported byte with every emulated cell, using XOR, subtraction and addition. The most common relation over the 100 traces gives the source cell and constant for each position. The export turns out to be a cell permutation with an XOR constant per cell.

```python
M = []
for j in range(80):
    best = []
    for i in range(80):
        for nm, f in (('x', lambda e, s: e ^ s), ('-', lambda e, s: e - s & 255), ('+', lambda e, s: e + s & 255)):
            v, n = Counter((f(e[j], s[i]) for s, e in E)).most_common(1)[0]
            best.append((n, nm, i, v))
    best.sort(reverse=True)
    M.append(best[:2])
```

### 4. Run the program backwards

Undo the export on `TERM`, then apply the inverse of each instruction from last to first. MUL is invertible because it multiplies by the odd number `2*y+1`. The CRC32 in the frame confirms the result.

```python
s = [0] * 80
for j in range(80):
    s[M[j][0][2]] = D[b'TERM'][j] ^ M[j][0][3]

def inv(s, P):
    s = list(s)
    for k in range(len(P) - 3, -1, -3):
        y, x, o = (P[k] ^ 159, P[k + 1] ^ 163, OP[P[k + 2] ^ 92])
        if o == 0:
            s[x] ^= y
        elif o == 1:
            s[x] = s[x] - y & 255
        elif o == 2:
            r = y & 7
            s[x] = (s[x] >> r | s[x] << 8 - r) & 255
        elif o == 3:
            s[x], s[y] = (s[y], s[x])
        elif o == 4:
            s[x] = s[x] - s[y] & 255
        elif o == 5:
            s[x] = s[x] * pow(2 * y + 1, -1, 256) & 255
        elif o == 6:
            s[x] ^= s[y]
    return bytes(s)
f = inv(s, P)
print(f)
n = f[2]
data = f[3:3 + n]
print(data, zlib.crc32(data).to_bytes(4, 'big') == f[3 + n:7 + n])
```

### 5. Open the archive

A decrypted record starts with `CVM4` and has two puzzles, each with a `SPEC` text and `DATA` in JSON. A wrong answer pair fails at the zlib step, so when a specification is ambiguous you can try every candidate pair.

```python
A = D[b'ARCV']
i = 0
RECS = []
while i < len(A):
    n = int.from_bytes(A[i:i + 4], 'big')
    RECS.append(A[i + 4:i + 4 + n])
    i += 4 + n

def opn(q, prev):
    x = RECS[q - 1]
    k = hashlib.shake_256(b'HA' + q.to_bytes(4, 'big') + prev.encode()).digest(len(x))
    return zlib.decompress((int.from_bytes(x, 'big') ^ int.from_bytes(k, 'big')).to_bytes(len(x), 'big'))

def parse(b):
    assert b[:4] == b'CVM4'
    i = 4
    o = []
    while i < len(b):
        n = int.from_bytes(b[i + 4:i + 8], 'big')
        t = b[i:i + 4]
        v = b[i + 8:i + 8 + n]
        i += 8 + n
        if t == b'SPEC':
            o.append([v.decode(), None])
        elif t == b'DATA':
            o[-1][1] = json.loads(v)
        else:
            print('??', t, n)
    return o

def tryrec(q, cands):
    for a in cands:
        try:
            r = opn(q + 1, '\n'.join(a))
        except Exception:
            continue
        return r if q == 54 else parse(r)
L = parse(opn(1, data.decode()))
```

### 6. Record 1

The first puzzle is a 24x24 nonogram with missing run lengths plus quadrant and diagonal totals. List every possible line pattern, propagate between rows and columns, and branch when propagation stops.

```python
import numpy as np
j = L[0][1][0]['json']
N = 24

def lines(runs, total):
    k = runs.count(None)
    out = set()
    rem = total - sum((r or 0 for r in runs))
    opts = [()] if k == 0 else [(rem,)] if k == 1 else [(a, rem - a) for a in range(1, rem)]
    for o in opts:
        it = iter(o)
        R = [r if r else next(it) for r in runs]
        sl = N - sum(R) - len(R) + 1
        if sl < 0:
            continue
        for c in itertools.combinations(range(sl + len(R)), len(R)):
            m = 0
            for i, (p, r) in enumerate(zip(c, R)):
                st = p - i + sum(R[:i]) + i
                m |= (1 << r) - 1 << st
            out.add(m)
    a = np.array(sorted(out), dtype=np.int64)
    return (a[:, None] >> np.arange(N) & 1).astype(np.int8)
T = [lines(r['runs'], r['total']) for r in j['rows']] + [lines(r['runs'], r['total']) for r in j['columns']]

def prop(T):
    T = list(T)
    G = -np.ones((N, N), np.int8)
    ch = True
    while ch:
        ch = False
        for i in range(48):
            g = G[i] if i < N else G[:, i - N]
            kn = g >= 0
            t = T[i]
            t = t[(t[:, kn] == g[kn]).all(1)]
            if len(t) == 0:
                return (None, None)
            T[i] = t
            s = t.sum(0)
            new = np.where(s == 0, 0, np.where(s == len(t), 1, -1))
            if (new != g).any():
                ch = True
                g[:] = new
    return (T, G)
q = j['quadrants']
di = j['diagonals']

def ok(G):
    for v, g in zip(q + di, [G[:12, :12], G[:12, 12:], G[12:, :12], G[12:, 12:], np.diag(G), np.diag(G[:, ::-1])]):
        if (g == 1).sum() > v or (g != 0).sum() < v:
            return False
    return True
sol = []

def rec(T):
    T, G = prop(T)
    if T is None or not ok(G):
        return
    if (G >= 0).all():
        sol.append(G)
        return
    i = min((i for i in range(48) if len(T[i]) > 1), key=lambda i: len(T[i]))
    if len(T[i]) < 60:
        for r in range(len(T[i])):
            U = list(T)
            U[i] = T[i][r:r + 1]
            rec(U)
    else:
        a, b = np.argwhere(G < 0)[0]
        for v in (0, 1):
            U = list(T)
            U[a] = T[a][T[a][:, b] == v]
            rec(U)
rec(T)
A = ''.join(map(str, sol[0].flatten()))
```

The second puzzle has gates that open periodically. Fit each gate's period, offset and open window from observations with a known number of faults, then run a dynamic program over (node, energy, risk, colours used, last colour, checkpoints, permit state) to find the cheapest route. The checkpoint rule can be read in two ways, so try both and let the decryption decide.

```python
g = L[1][1][0]['json']
S = {}
for x in g['gates']:
    c = [(p, a, s) for p in range(g['period_range'][0], g['period_range'][1] + 1) for a in range(p) for s in range(1, p) if sum((((t - a) % p < s) != bool(o) for t, o in x['observations'])) == x['faults']]
    S[x['gate']] = c[0]
n = L[1][1][1]['json']
adj = defaultdict(list)
for e in n['edges']:
    adj[e[1]].append(e)
cps = n['checkpoints']

def route(anyorder):
    lv = defaultdict(dict)
    st = n['nodes'][0]
    end = n['nodes'][-1]
    best = None
    lv[0][st, 0, 0, 0, -1, 0, 0] = (0, (st,), '')
    for t in range(n['deadline'] + 1):
        for (u, en, ri, mask, last, cp, vs), (c, path, vid) in lv.pop(t, {}).items():
            if u == end:
                if cp == 3 and mask == 15 and (vs == 2):
                    k = (c, t, path, vid)
                    best = min(best, k) if best else k
                continue
            for e in adj[u]:
                w = e[2]
                p, a, s = S[e[8]]
                d = t
                while (d - a) % p >= s:
                    d += 1
                T2 = d + e[4]
                E2 = en + e[5]
                R2 = ri + e[6]
                if T2 > n['deadline'] or E2 > n['energy'] or R2 > n['risk']:
                    continue
                base = c + (n['change_fee'] if last not in (-1, e[7]) else 0)
                cp2 = cp
                if w == cps[0]:
                    cp2 |= 1
                if w == cps[1]:
                    cp2 |= 2
                got = cp2 != 0 if anyorder else cp2 & 1
                for use in (0, 1) if vs == 1 and e[7] == n['permit_color'] else (0,):
                    v2 = 2 if use else 1 if got and vs == 0 else vs
                    k = (w, E2, R2, mask | 1 << e[7], e[7], cp2, v2)
                    val = (base + (max(0, e[3] - n['permit_discount']) if use else e[3]), path + (w,), e[0] if use else vid)
                    o = lv[T2].get(k)
                    if o is None or val < o:
                        lv[T2][k] = val
    return best
cands = []
for ao in (True, False):
    b = route(ao)
    cands.append([A, ';'.join((f'{k}:{p},{a},{s}' for k, (p, a, s) in sorted(S.items()))) + '|' + '>'.join(b[2]) + f'|{b[3]}|{b[0]}|{b[1]}'])
L = tryrec(1, cands)
```

### 7. The rest of the chain

Some of the other puzzle types:

| Record | Puzzle type |
|---|---|
| 5 | lookup cipher, then a minimum-cost flow |
| 7 | exact cover of a plate with irregular pieces |
| 13 | 169 unknown bits from known cells and parity equations |
| 15 | clock calibration for several devices |
| 28 | cheapest parse of a string under a weighted grammar |
| 36 | cage puzzle with given cells |
| 43 | best state path with transition and emission costs |
| 47 | matching records by signature, then an affine cipher with damaged samples |

The clock calibration in record 15 shows how the noisy ones are handled. Each device follows `raw = g*t + b + t//p`. For every allowed gain and step period, the most common offset is the candidate, and the right pair is the one nearly all samples agree on. The second half is a lookup of (state, symbol) transitions.

```python
j = L[0][1][0]['json']
D = defaultdict(list)
C = {}
for r in j['calibration']:
    D[r['device']].append((r['reference'], r['raw']))
lo, hi = j['step_period_bounds']
for d, V in sorted(D.items()):
    c = []
    for g in j['gain_options']:
        for p in range(lo, hi + 1):
            b, n = Counter((y - g * t - t // p for t, y in V)).most_common(1)[0]
            if n >= len(V) - 5 and abs(b) <= 800:
                c.append((g, b, p))
    C[d] = c[0]
ev = []
for e in j['events']:
    g, b, p = C[e['device']]
    a = 0
    h = e['raw']
    f = lambda t: g * t + b + t // p
    a = (e['raw'] - b) * p // (g * p + 1)
    c = [t for t in range(a - 5, a + 6) if f(t) == e['raw']]
    assert len(c) == 1
    ev.append((c[0], e['id']))
a = ','.join((i for _, i in sorted(ev))) + '|' + ';'.join((f'{d}:{g},{b},{p}' for d, (g, b, p) in sorted(C.items())))
j = L[1][1][0]['json']
M = {(s, o): (i, n) for s, i, o, n in j['probes']}
s = 0
b = ''
for o in j['target']:
    i, s = M[s, o]
    b += str(i)
L = tryrec(15, [[a, b]])
```

From record 48 on, the puzzle types repeat with new data, so matching each puzzle by title to an earlier solver finishes the chain. The answers to record 54 open record 55, which is the flag.

## Flag

```
BYPASS_CTF{hollow_automaton_02be89f94ee7acaa85671ca7c3b50e9f}
```
