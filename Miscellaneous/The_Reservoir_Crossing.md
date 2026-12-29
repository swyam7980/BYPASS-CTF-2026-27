# The Reservoir Crossing

Miscellaneous, 100 points

## Challenge

> A small group of survivors attempted to cross a flooded reservoir with a limited supply of food and fuel. Their route register contains several plans, measurements and conflicting schedules. Determine which plans could actually have worked, and the register may reveal why the group never reached its destination.

Handout: `The_Reservoir_Crossing.txt`. No remote target.

## Analysis

The handout is one JSON document with a `title`, a three-entry `register`, a `token` rule and a sealed `notebook` of 21 pages.

The register has three small optimisation tasks. The token is the SHA-256 of the compact JSON list of their results:

1. Fuel route: a directed graph with 14 nodes and edges `(from, to, time, fuel)`, a fuel budget of 40, and four portal nodes. You may jump once between two distinct portals for time 4 and no fuel. Return the lexicographically smallest `[time, fuel, portal_used]`.
2. Dispatch jobs: twelve jobs on one worker, each with a duration, deadline and profit. Maximise profit, then minimise the finish time, then the job mask.
3. Relief assignment: an 8x8 cost matrix where exactly `quota = 2` matches must pair group-0 missions with group-0 couriers. Return the minimum cost and the smallest assignment.

The notebook is sealed with `key = SHA256(prev || salt)` and an HMAC-SHA256 keystream over `u16be(page) || u32be(counter)`, then zlib and a SHA-256 check. The first `prev` is the token. Every later one is the canonical answer to the previous page.

## Solution

### 1. Notebook helper

Save this as `lib.py` next to the handout. `op` decrypts a page, `st` loads page `n` using the answers stored so far, and `done` saves an answer to `a.json` only if it opens the next page.

```python
import json, hashlib, hmac, base64, zlib
D = json.load(open('The_Reservoir_Crossing.txt', encoding='utf-8'))

def op(n, prev):
    N = D['notebook']
    p = N['pages'][n - 1]
    b = base64.b64decode(p['body'])
    k = hashlib.sha256(prev.encode() + bytes.fromhex(N['salt'])).digest()
    s = b''
    c = 0
    while len(s) < len(b):
        s += hmac.new(k, n.to_bytes(2, 'big') + c.to_bytes(4, 'big'), hashlib.sha256).digest()
        c += 1
    try:
        x = zlib.decompress(bytes((a ^ y for a, y in zip(b, s))))
    except zlib.error:
        return None
    assert hashlib.sha256(x).hexdigest() == p['sha256']
    return x.decode()

def st(n):
    A = json.load(open('a.json'))[:n]
    return (A, json.loads(op(n, A[n - 1])))

def done(n, A, s, lim=14000):
    r = op(n + 1, s)
    print('OK' if r else 'WRONG', s[:300])
    if r:
        json.dump(A + [s], open('a.json', 'w'))
        print(len(r), r[:lim])
    return bool(r)
```

### 2. Solve the register

Run Dijkstra over states `(fuel, portal_used, node)`, brute-force all 2^12 job subsets (each checked in earliest-deadline order), and try all `8!` assignments filtered by the quota. The hash, `118b96c7e5f9b1decd189f4e6955a19baffb89e48e04ab35275c3614cf02c3ab`, opens page 1.

```python
from lib import *
import heapq, itertools
a, b, c = D['register']
q = [(0, 0, 0, 0)]
best = None
seen = set()
while q:
    t, f, u, v = heapq.heappop(q)
    if (f, u, v) in seen:
        continue
    seen.add((f, u, v))
    if v == a['nodes'] - 1:
        best = [t, f, u]
        break
    for x, y, T, F in a['edges']:
        if x == v and f + F <= a['budget']:
            heapq.heappush(q, (t + T, f + F, u, y))
    if not u and v in a['portals']:
        for y in a['portals']:
            if y != v:
                heapq.heappush(q, (t + 4, f, 1, y))
r = [best]
d, l, p = (b['durations'], b['deadlines'], b['profits'])
n = len(d)
B = None
for m in range(1 << n):
    s = sorted((i for i in range(n) if m >> i & 1), key=lambda i: l[i])
    t = 0
    for i in s:
        t += d[i]
        if t > l[i]:
            break
    else:
        k = (-sum((p[i] for i in s)), t, m)
        if B is None or k < B:
            B = k
r.append([-B[0], B[1], B[2]])
C = c['costs']
g = c['groups']
r.append(list(min(((sum((C[i][j] for i, j in enumerate(P))), list(P)) for P in itertools.permutations(range(8)) if sum((g[i] == 0 == g[j] for i, j in enumerate(P))) == c['quota']))))
s = json.dumps(r, separators=(',', ':'))
h = hashlib.sha256(s.encode()).hexdigest()
print('ANSWER', s, h)
print('ANSWER', op(1, h))
json.dump([h], open('a.json', 'w'))
```

### 3. Solve the 20 pages

| Page | Puzzle | Page | Puzzle |
|---|---|---|---|
| 1 | timed route with checkpoints, periodic edges, vouchers | 11 | bin packing with incompatible pairs |
| 2 | fixed-point mechanics with an unknown tick shift | 12 | balanced min-cut with group quotas |
| 3 | 24x24 nonogram with erased runs | 13 | minimum-weight triangulation of a 56-gon |
| 4 | crew scheduling, two tasks per crew | 14 | weighted CYK-style parse tree |
| 5 | 8x8 Latin square with sum cages (z3) | 15 | 3-dimensional knapsack |
| 6 | binary ultrametric tree from shuffled noisy measurements | 16 | mixed-radix digits under an export permutation |
| 7 | min-cost integral flow | 17 | reversible byte VM with an unknown opcode map |
| 8 | subset matching mass, flux and class counts | 18 | 9-tap filter with bias and replaced readings |
| 9 | registry matching under axis permutation and signs | 19 | constant-acceleration track among clutter |
| 10 | quadratic assignment with forbidden sites | 20 | 5x3 job shop, minimum makespan |

Five of the solvers are shown here. The others are listed by technique only.

Page 1, timed route. A label-setting search in node order, with state `(last colour, colours seen, checkpoints passed, voucher used)` and Pareto pruning on cost, time, energy and risk.

```python
from lib import *
A, q0 = st(1)
j = q0['evidence'][0]['json']
N = j['nodes']
E = j['edges']
out = {}
for e in E:
    out.setdefault(e[1], []).append(e)
cols = {e[7] for e in E}
full = sum((1 << c for c in cols))
c1, c2 = j['checkpoints']
assert all((N.index(e[1]) < N.index(e[2]) for e in E))
L = {n: {} for n in N}
L[N[0]][-1, 0, 0, 0] = [(0, 0, 0, 0, (N[0],), '')]

def dom(a, b):
    return a[1] <= b[1] and a[2] <= b[2] and (a[3] <= b[3]) and (a[0] < b[0] or (a[0] == b[0] and (a[4], a[5]) <= (b[4], b[5])))
for n in N[:-1]:
    for (col, mask, s, u), ls in L[n].items():
        for c, t, en, ri, p, v in ls:
            for id, o, d, toll, dur, ee, rr, cc, per, ph, op_ in out.get(n, []):
                t2 = t
                while (t2 - ph) % per >= op_:
                    t2 += 1
                t2 += dur
                if en + ee > j['energy'] or ri + rr > j['risk'] or t2 > j['deadline']:
                    continue
                fee = j['change_fee'] if col not in (-1, cc) else 0
                s2 = s
                if d == c1 and s == 0:
                    s2 = 1
                if d == c2 and s == 1:
                    s2 = 2
                opts = [(toll, u, v)]
                if s >= 1 and (not u) and (cc == j['permit_color']):
                    opts.append((max(0, toll - j['permit_discount']), 1, id))
                for tt, u2, v2 in opts:
                    lab = (c + tt + fee, t2, en + ee, ri + rr, p + (d,), v2)
                    k = (cc, mask | 1 << cc, s2, u2)
                    l = L[d].setdefault(k, [])
                    if any((dom(a, lab) for a in l)):
                        continue
                    l[:] = [a for a in l if not dom(lab, a)] + [lab]
F = [(a[0], a[1], a[4], a[5]) for k, l in L[N[-1]].items() if k[1] == full and k[2] == 2 and k[3] for a in l]
b = min(F)
s = '>'.join(b[2]) + f'|{b[3]}|{b[0]}|{b[1]}'
done(1, A, s)
```

Page 3, nonogram with erased runs. Enumerate every line pattern compatible with the known runs and the line total, propagate the forced cells together with the quadrant and diagonal counts, and branch on the line with the fewest candidates.

```python
from lib import *
import numpy as np, itertools
A, q0 = st(3)
j = q0['evidence'][0]['json']
n = 24

def cands(c):
    r = c['runs']
    nu = [i for i, x in enumerate(r) if x is None]
    miss = c['total'] - sum((x or 0 for x in r))
    S = set()
    for vals in itertools.product(range(1, miss + 1), repeat=len(nu)):
        if sum(vals) != miss:
            continue
        q = list(r)
        for i, x in zip(nu, vals):
            q[i] = x
        k = len(q)
        e = n - sum(q)
        for pos in itertools.combinations(range(e + 1), k):
            row = [0] * n
            off = 0
            for p, l in zip(pos, q):
                row[p + off:p + off + l] = [1] * l
                off += l
            S.add(tuple(row))
    return np.array(sorted(S), dtype=np.int8)
C = [cands(c) for c in j['rows']] + [cands(c) for c in j['columns']]
G0 = -np.ones((n, n), dtype=np.int8)
sols = []
Q = np.array([[(r >= 12) * 2 + (c >= 12) for c in range(n)] for r in range(n)])
M = [(Q == q, j['quadrants'][q]) for q in range(4)] + [(np.eye(n, dtype=bool), j['diagonals'][0]), (np.eye(n, dtype=bool)[:, ::-1], j['diagonals'][1])]

def prop(G, C):
    C = list(C)
    dirty = set(range(48))
    while dirty:
        i = dirty.pop()
        ln = G[i] if i < n else G[:, i - n]
        kn = ln >= 0
        c = C[i]
        c = c[(c[:, kn] == ln[kn]).all(1)]
        if not len(c):
            return None
        C[i] = c
        mn = c.min(0)
        mx = c.max(0)
        for t in np.nonzero((mn == mx) & ~kn)[0]:
            if i < n:
                G[i, t] = mn[t]
                dirty.add(n + t)
            else:
                G[t, i - n] = mn[t]
                dirty.add(t)
        if not dirty:
            for m, q in M:
                a = (G[m] == 1).sum()
                u = (G[m] < 0).sum()
                if a > q or a + u < q:
                    return None
                if u and (a == q or a + u == q):
                    for y, x in zip(*np.nonzero(m & (G < 0))):
                        G[y, x] = int(a != q)
                        dirty |= {int(y), n + int(x)}
    return C
nodes = 0

def go(G, C):
    global nodes
    nodes += 1
    C = prop(G, C)
    if C is None or len(sols) > 1:
        return
    if (G >= 0).all():
        sols.append(''.join(map(str, G.ravel())))
        return
    i = min((i for i in range(48) if len(C[i]) > 1), key=lambda i: len(C[i]))
    for c in C[i]:
        H = G.copy()
        if i < n:
            H[i] = c
        else:
            H[:, i - n] = c
        go(H, C)
go(G0, C)
for s in sols:
    if done(3, A, s):
        break
```

Page 13, minimum-weight triangulation. This is the standard interval DP over polygon vertices, carrying the sorted diagonal list to break ties.

```python
from lib import *
A, q = st(13)
j = q['evidence'][0]['json']
W_ = j['diagonal_cost']
n = j['vertices']
f = {(i, i + 1): (0, ()) for i in range(n)}
for L in range(2, n):
    for i in range(n - L):
        k = i + L
        c, p = min(((f[i, m][0] + f[m, k][0], tuple(sorted(f[i, m][1] + f[m, k][1]))) for m in range(i + 1, k)))
        if L < n - 1:
            c += W_[i][k]
            p = tuple(sorted(p + ((i, k),)))
        f[i, k] = (c, p)
c, p = f[0, n - 1]
done(13, A, f'{c}|' + ','.join((f'{a}-{b}' for a, b in p)))
```

Page 17, reversible VM with an unknown opcode map. Try the assignments of the seven opcode meanings and keep the one for which a consistent register export permutation exists across all traces. Then run the target program backwards from its terminal state.

```python
from lib import *
from itertools import permutations
A, q = st(17)
j = q['evidence'][0]['json']
T = [(bytes.fromhex(t['before']), t['instructions'], bytes.fromhex(t['exported_after'])) for t in j['compound_traces']]
rol = lambda x, k: (x << k | x >> 8 - k) & 255 if k else x

def run(r, ins, M):
    r = list(r)
    for o, a, b in ins:
        m = M[o]
        if m == 'XOR':
            r[a] ^= b
        elif m == 'ADD':
            r[a] = r[a] + b & 255
        elif m == 'ROL':
            r[a] = rol(r[a], b % 8)
        elif m == 'SWAP':
            r[a], r[b] = (r[b], r[a])
        elif m == 'MIX':
            r[a] = r[a] + r[b] & 255
        elif m == 'MUL':
            r[a] = r[a] * (b | 1) & 255
        else:
            r[a] ^= r[b]
    return r
ops = sorted({i[0] for _, I, _ in T for i in I})
N = ['XOR', 'ADD', 'ROL', 'SWAP', 'MIX', 'MUL', 'XORMIX']
big = {i[0] for _, I, _ in T for i in I if i[2] >= 20}
G = []
for p in permutations(N):
    M = dict(zip(ops, p))
    if any((M[o] in ('SWAP', 'MIX', 'XORMIX') for o in big)):
        continue
    C = [set(range(20)) for _ in range(20)]
    for b, I, e in T:
        try:
            r = run(b, I, M)
        except IndexError:
            C = [set()]
            break
        C = [{k for k in c if r[k] == e[s]} for s, c in enumerate(C)]
        if not all(C):
            break
    if all(C):
        G.append((M, C))
p = q['evidence'][1]['json']
M, C = G[0]
P = [min(c) for c in C]
r = [0] * 20
for s, b in enumerate(bytes.fromhex(p['exported_terminal'])):
    r[P[s]] = b
for o, a, b in reversed(p['instructions']):
    m = M[o]
    if m == 'XOR':
        r[a] ^= b
    elif m == 'ADD':
        r[a] = r[a] - b & 255
    elif m == 'ROL':
        k = b % 8
        r[a] = (r[a] >> k | r[a] << 8 - k) & 255
    elif m == 'SWAP':
        r[a], r[b] = (r[b], r[a])
    elif m == 'MIX':
        r[a] = r[a] - r[b] & 255
    elif m == 'MUL':
        r[a] = r[a] * pow(b | 1, -1, 256) & 255
    else:
        r[a] ^= r[b]
done(17, A, bytes(r).hex() + '|' + ','.join(map(str, P)) + '|' + ','.join((f'{o}:{M[o]}' for o in sorted(M))))
```

Page 20, 5x3 job shop. A DP over `(progress, job ready times, machine ready times)` keeps the lexicographically smallest dispatch order for each state.

```python
from lib import *
A, q = st(20)
j = q['evidence'][0]['json']
J = j['jobs']
n = len(J)
L = {((0,) * n, (0,) * n, (0,) * 3): ()}
for _ in range(3 * n):
    N = {}
    for (p, r, m), s in L.items():
        for i in range(n):
            if p[i] < 3:
                k, d = J[i][p[i]]
                t = max(r[i], m[k]) + d
                K = (p[:i] + (p[i] + 1,) + p[i + 1:], r[:i] + (t,) + r[i + 1:], m[:k] + (t,) + m[k + 1:])
                v = s + (i,)
                if K not in N or v < N[K]:
                    N[K] = v
    L = N
b = min(((max(m), s) for (p, r, m), s in L.items()))
done(20, A, f'{b[0]}|' + ','.join(map(str, b[1])))
```

### 4. Read the flag

The page 20 answer opens page 21, which is the flag.

## Flag

`BYPASS_CTF{c4rry_7h3_w319h7_70937h3r}`

## Notes

- Several pages ask for one canonical answer under tie-breaking rules, so an answer can satisfy the constraints and still be wrong. Decrypting the next page is the check.
