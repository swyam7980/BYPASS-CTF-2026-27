# Silver Lake Supply Run

Miscellaneous | 150 points

## Challenge

A supply convoy attempting to reach Silver Lake vanished during a brutal winter storm. Its surviving route register documents hazardous crossings, limited supplies, delayed departures and a series of difficult logistical decisions. The travelers updated their plans as conditions changed, leaving behind a record of their reasoning. Their final destination remains unknown, although the register may reveal where they intended to go.

Handout: Silver_Lake_Supply_Run.txt

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `Silver_Lake_Supply_Run.txt` | Handout. JSON with one readable puzzle, 43 encrypted pages and a sealed archive |

## Analysis

The register is a chain of algorithm problems. Only the first, "Two couriers", is readable. The handout's `register` section explains the rest: the SHA-256 of a page's answer, written as compact JSON, is the key for the next page. An exact answer is required each time, including counts modulo 1000000007 and any tie-breaking rules, because one wrong digit gives a useless key.

After the 43 puzzles comes an archive token, and the archive it opens contains a second chain.

## Solution

### 1. The register

The key stream is BLAKE2s in counter mode, keyed with the hash of the answer. Every page has a SHA-256 digest, so a wrong answer shows up at once. In the driver, `solvers` maps a page number to the function that solves it:

```python
import json, hashlib
D = json.load(open('Silver_Lake_Supply_Run.txt', encoding='utf-8'))
def canon(r):
    return json.dumps(r, separators=(',', ':'), ensure_ascii=True, sort_keys=True).encode()

def dec(key, nonce, ct):
    s = b''
    i = 0
    while len(s) < len(ct):
        s += hashlib.blake2s(nonce + i.to_bytes(4, 'big'), key=key, digest_size=32).digest()
        i += 1
    return bytes((a ^ b for a, b in zip(ct, s)))

prev = D['first_docket']
n = 1
for doc in D['remaining_dockets']:
    r = solvers[n](prev['data'])
    pt = dec(hashlib.sha256(canon(r)).digest(), bytes.fromhex(doc['nonce']), bytes.fromhex(doc['ciphertext']))
    assert hashlib.sha256(pt).hexdigest() == doc['digest'], n
    n = doc['number']
    try:
        prev = json.loads(pt)
    except Exception:
        open('token.txt', 'wb').write(pt)  # page 44
        break
```

| Pages | Puzzles |
|---|---|
| 1-6 | Two couriers, Rooted stores, Fuel voucher, Departures, Alternating checkpoints, Packing-list corrections |
| 7-12 | Weekly supply inventory, Marked bridge repair, Crew assignment, Crate order, Quarantine camps, Secure perimeter |
| 13-18 | Inventory ledger, Repair crews, Sparse route alignment, Dormant emergency register, Alternating departures, Convoy grouping |
| 19-24 | Fifteen-day watch, Tree message registers, Shelter approach, Resource allocations, Supply game, Circular delivery manifest |
| 25-30 | Marked night tour, Ration distribution, Uncertain radio route, Forbidden dispatch strings, Emergency gate network, Guard posts on the drainage tree |
| 31-36 | Radio dispatch components, Inventory checksum windows, Dispatch deadlines, Crate dominos on a damaged floor, Balanced cargo partitions, Three relief depots |
| 37-43 | Alternating slope route, Damaged manifest alignment, Bridge opening schedule, Quota-constrained courier assignment, Multi-signature route, Ration-budget frontier, Five alternate escape paths |

The first two solvers as examples. The other 41 are not covered in code here.

Page 1, Two couriers. Both couriers advance diagonal by diagonal, with the best total and the number of ways kept per pair of rows:

```python
M = 10 ** 9 + 7

def solve(d):
    g = d['grid']
    R = len(g)
    C = len(g[0])
    cur = {(0, 0): (g[0][0], 1)}
    for t in range(1, R + C - 1):
        n = {}
        for (a, b), (v, c) in cur.items():
            for x in (a, a + 1):
                for y in (b, b + 1):
                    if x >= R or y >= R or (not 0 <= t - x < C) or (not 0 <= t - y < C):
                        continue
                    if g[x][t - x] is None or g[y][t - y] is None:
                        continue
                    if x == y and t != R + C - 2:
                        continue
                    w = v + g[x][t - x] + (g[y][t - y] if x != y else 0)
                    o = n.get((x, y), (-1, 0))
                    if w > o[0]:
                        n[x, y] = (w, c)
                    elif w == o[0]:
                        n[x, y] = (w, o[1] + c)
        cur = n
    v, c = cur[R - 1, R - 1]
    return [v, c % M]
```

Page 2, Rooted stores. A tree knapsack:

```python
def solve(d):
    p, c, v, B = (d['parent'], d['cost'], d['value'], d['budget'])
    n = len(p)
    ch = [[] for _ in p]
    for i, q in enumerate(p):
        if q is not None:
            ch[q].append(i)
    N = -10 ** 9

    def f(u):
        a = [N] * (B + 1)
        if c[u] <= B:
            a[c[u]] = v[u]
        for w in ch[u]:
            b = f(w)
            b[0] = max(b[0], 0)
            a = [max((a[i - j] + b[j] for j in range(i + 1))) for i in range(B + 1)]
        return a
    a = f(0)
    m = max(a)
    return [m, a.index(m)]
```

Page 44 is a 64-character archive token.

### 2. The sealed archive

The key is the SHA-256 of the token. The base64 data is XORed with an HMAC-SHA256 stream over nonce and counter, then inflated.

```python
import json, hashlib, hmac, base64, zlib
D = json.load(open('Silver_Lake_Supply_Run.txt', encoding='utf-8'))
t = open('token.txt', 'rb').read()
s = D['sealed_archive']
k = hashlib.sha256(t).digest()
n = bytes.fromhex(s['descriptor']['nonce'])
c = base64.b64decode(s['data'])
st = b''.join((hmac.new(k, n + i.to_bytes(4, 'big'), 'sha256').digest() for i in range(len(c) // 32 + 1)))
p = zlib.decompress(bytes((a ^ b for a, b in zip(c, st))))
print(len(p), hashlib.sha256(p).hexdigest() == s['descriptor']['sha256'])
open('archive.txt', 'wb').write(p)
```

### 3. The archive's dispatch

The first line of the archive describes a layered graph with a cost and a reward on every edge, a budget, and a table of glyphs. Dynamic programming over (node, cost so far) finds the path with the highest reward within the budget. The glyphs along it spell a `DISPATCH-49B3...2998` string.

### 4. The second chain

The remaining lines are 19 base85 records:

```text
plain_n = inflate(cipher_n XOR SHAKE256("WS" || u32be(n) || previous answers))
```

The dispatch opens record 1, and each pair of answers joined by a line feed opens the next. Steps 3 and 4 together, with `solvers2` mapping a record number to its solver:

```python
import json, hashlib, base64, zlib
L = open('archive.txt', encoding='utf-8').read().split('\n')
h = json.loads(L[0])
X = {(0, 0): (0, ())}
for lay in h['layers']:
    N = {}
    for (u, c), (v, p) in X.items():
        for a, b, w, r in lay:
            if a == u and c + w <= h['budget']:
                z = (v - r, p + (b,))
                k = (b, c + w)
                if k not in N or z < N[k]:
                    N[k] = z
    X = N
v, p = min(X.values())
prev = ''.join((g[i] for g, i in zip(h['glyphs'], p)))
print('dispatch', -v, prev)
for l in L[1:]:
    if not l.strip():
        continue
    s, c = l.split('|', 1)
    n = int(s)
    c = base64.b85decode(c)
    k = hashlib.shake_256(h['archive-record']['domain'].encode() + n.to_bytes(4, 'big') + prev.encode()).digest(len(c))
    pt = zlib.decompress(bytes(a ^ b for a, b in zip(c, k)))
    if n == h['archive-record']['count']:
        print(pt.decode())
        break
    prev = '\n'.join(solvers2[n](x) for x in json.loads(pt)['cases'])
```

| # | Puzzles | # | Puzzles |
|---|---|---|---|
| 1 | Sable Grammar: Fractured Dialects / Mutual Preference | 10 | Numbered Shares / Frozen Recurrence |
| 2 | Polyform Foundry / Single-Pass Itinerary | 11 | State Echo / Threefold Budget |
| 3 | Sequence Alignment / Coupled Placement | 12 | Hidden Dendrite / Fragmented Seating |
| 4 | Postfix Scriptorium / Cipher Cages | 13 | Weighted Syntax / Ivory Mosaic: Missing Runs |
| 5 | Black Pendulum: Phantom Clock / Red Dispatch: Shared Rig | 14 | Network Projection / Blackout Timetable |
| 6 | Twofold Inventory / Factory Interlock | 15 | Serial Operators / Nonlinear Parity |
| 7 | Trajectory Forge / Latent Channel | 16 | Fracture Plane / Locked Circuit: Clockwork Labyrinth |
| 8 | State Bus / Balanced Severance | 17 | Clockwork Oracle: Scrambled Register Bus / Integer Lifts |
| 9 | Matching Vault / Interference Spectrum | 18 | Mixed Radix / Subset Transcript |

As an example, record 2. Polyform Foundry is an exact cover by backtracking on the most constrained cell or piece. Single-Pass Itinerary is a travelling salesman path with precedence rules, solved by dynamic programming over subsets:

```python
J = lambda c, i=0: c['observations'][i]['json']
def poly(j):
    H = {tuple(h) for h in j['holes']}
    F = {(x, y) for x in range(j['width']) for y in range(j['height'])} - H
    A = {k: tuple(v) for k, v in j['anchors'].items()}
    P = {}
    for k, c in j['pieces'].items():
        s = set()
        for f in range(8):
            q = c
            if f & 4:
                q = [(-x, y) for x, y in q]
            for _ in range(f & 3):
                q = [(-y, x) for x, y in q]
            for x, y in q:
                t = frozenset(((a - x + A[k][0], b - y + A[k][1]) for a, b in q))
                if t <= F and (not any((A[z] in t for z in A if z != k))):
                    s.add(t)
        P[k] = s
    S = []

    def go(F, U, sol):
        if not U:
            if not F:
                S.append(dict(sol))
            return
        best = None
        for k in U:
            o = [(k, t) for t in P[k] if t <= F]
            if best is None or len(o) < len(best):
                best = o
        for c in F:
            o = [(k, t) for k in U for t in P[k] if c in t and t <= F]
            if len(o) < len(best):
                best = o
        for k, t in best:
            go(F - t, U - {k}, {**sol, k: t})
    go(frozenset(F), frozenset(P), {})
    print('covers', len(S))
    s = S[0]
    return '|'.join((k + ':' + ','.join(('%d.%d' % p for p in sorted(s[k], key=lambda p: (p[1], p[0])))) for k in sorted(s)))

def tour(j):
    C = j['costs']
    n = len(C)
    P = [0] * n
    for a, b in j['precedence']:
        P[b] |= 1 << a
    X = {(1, 0): (0, (0,))}
    for s in range(n - 1):
        N = {}
        for (m, u), (v, p) in X.items():
            for w in range(1, n):
                if m >> w & 1 or C[u][w] is None or P[w] & m != P[w] or ((w == n - 1) != (s == n - 2)):
                    continue
                z = (v + C[u][w], p + (w,))
                k = (m | 1 << w, w)
                if k not in N or z < N[k]:
                    N[k] = z
        X = N
    v, p = min(X.values())
    return '%d|%s' % (v, ','.join(map(str, p)))

def solve(c):
    j = J(c)
    return poly(j) if 'pieces' in j else tour(j)
```

The other solvers of the second chain are not covered here.

Record 19 is the flag.

## Flag

`BYPASS_CTF{0n3_m0r3_m1l3_83f0r3_d4wn}`

## Verification and dead ends

- All pages of the first chain match their SHA-256 digests.
- The opened archive matches the SHA-256 in its descriptor.
- The second chain has no separate digest. There, each record inflating correctly confirms the answers before it.
