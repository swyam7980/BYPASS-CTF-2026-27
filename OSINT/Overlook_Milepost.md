# Overlook Milepost

OSINT | 100 points

## Challenge

Author: jasuskixd

A Jackson scout found a marked trail map inside a lookout station beyond the highway. The patrol report contains measurements made from several landmarks, but some readings conflict with one another. The map may still reveal where the missing scouts stopped and what they recovered at those locations.

Handout: Overlook_Milepost.png

Flag format: `BYPASS_CTF{...}`

## Files

- `Overlook_Milepost.png`: a 148x37 image. Most of the file is a `tEXt` chunk named "Survey", about 168 KB of JSON.

## Analysis

The challenge is listed as OSINT, but no outside research is involved. The picture is four 37x37 charts side by side, where each pixel is one map cell. The JSON gives the colour legend, the landmark coordinates, distance readings to hidden targets, and a "notebook" of 20 encrypted pages.

The conflicting readings in the description are literal: each target has six squared distances and one of them is wrong. The charts give a token that opens the first page, and the answer to each page opens the next.

## Solution

### 1. Extract the survey

The `tEXt` chunk is the first one after `IHDR`:

```python
# usage: python extract.py Overlook_Milepost.png survey.json
import sys, struct
b = open(sys.argv[1], 'rb').read()
n, = struct.unpack('>I', b[33:37])
d = b[41:41 + n].split(b'\0', 1)[1]
open(sys.argv[2], 'wb').write(d)
```

### 2. Read the charts

For each chart:

1. Find the six landmark pixels by colour.
2. Fit the affine map modulo 37 that takes landmark coordinates to pixel positions.
3. For each target, find the only cell that agrees with five of its six squared distances.
4. Map that cell to a pixel and read the terrain index from the legend.

The results are written as a compact JSON array of `[chart,x,y,terrain index]`. Its SHA-256 is the token.

```python
# usage: python charts.py Overlook_Milepost.png survey.json token.txt
import sys, json, hashlib, itertools
from PIL import Image
im = Image.open(sys.argv[1]).convert('RGB')
j = json.load(open(sys.argv[2]))
P = 37
L = [tuple(c) for c in j['legend']]
K = [tuple(c) for c in j['landmark_palette']]
tok = []
for c in sorted(j['charts'], key=lambda c: c['chart']):
    n = c['chart']
    px = {(x, y): im.getpixel((n * P + x, y)) for x in range(P) for y in range(P)}
    pos = [[p for p, v in px.items() if v == k] for k in K]
    lm = c['landmark_coordinates']
    print(n, 'landmarks', pos, 'nonlegend', sum((v not in L and v not in K for v in px.values())))
    sols = []
    for ps in itertools.product(*pos):
        rows = [[(a, b, (ps[0][i] - a * lm[0][0] - b * lm[0][1]) % P) for a in range(P) for b in range(P) if all(((a * (x - lm[0][0]) + b * (y - lm[0][1]) - (q[i] - ps[0][i])) % P == 0 for (x, y), q in zip(lm, ps)))] for i in (0, 1)]
        sols += list(itertools.product(*rows))
    print(' affine', sols)
    A, B = sols[0]
    for o in c['range_observations']:
        t = [(x, y) for x in range(P) for y in range(P) if [x, y] not in lm and sum(((x - u) ** 2 + (y - v) ** 2 == d for (u, v), d in zip(lm, o))) == 5]
        x, y = t[0]
        col = px[(A[0] * x + A[1] * y + A[2]) % P, (B[0] * x + B[1] * y + B[2]) % P]
        i = min(range(len(L)), key=lambda i: sum(((a - b) ** 2 for a, b in zip(L[i], col))))
        print(' ', t, col, i)
        tok.append([n, x, y, i])
s = json.dumps(tok, separators=(',', ':'))
h = hashlib.sha256(s.encode()).hexdigest()
print(s, h)
open(sys.argv[3], 'w').write(h)
```

### 3. Open the notebook

The key for a page is the SHA-256 of the previous answer followed by the salt. Page 1 uses the token. The keystream is HMAC-SHA256 over the page number and a counter, and the XORed result is zlib data. The script opens as many pages as there are answers, one per line in `answers.txt`:

```python
# usage: python notes.py survey.json <output dir> token.txt answers.txt
import sys, json, hashlib, hmac, base64, zlib, os
j = json.load(open(sys.argv[1]))['notebook']
out = sys.argv[2]
salt = bytes.fromhex(j['salt'])
ans = [open(sys.argv[3]).read().strip()] + [a for a in open(sys.argv[4]).read().split('\n') if a] if os.path.exists(sys.argv[4]) else [open(sys.argv[3]).read().strip()]
for p, a in zip(j['pages'], ans):
    n = p['number']
    k = hashlib.sha256(a.encode() + salt).digest()
    b = base64.b64decode(p['body'])
    ks = b''.join((hmac.digest(k, n.to_bytes(2, 'big') + c.to_bytes(4, 'big'), 'sha256') for c in range(len(b) // 32 + 1)))
    try:
        d = zlib.decompressobj()
        t = d.decompress(bytes((x ^ y for x, y in zip(b, ks))), 50000000)
    except zlib.error as e:
        print(n, 'FAIL', e)
        break
    print(n, len(t), hashlib.sha256(t).hexdigest() == p['sha256'])
    open(f'{out}/note{n:02}.txt', 'wb').write(t)
    last = t
print(last[:3000])
```

### 4. Solve pages 1 to 19

Each page is a JSON document with its data under `evidence`. Each needs its own solver:

| Page | Task |
|---|---|
| 1 | Assemble a 7x7 mural from 49 rotated tiles |
| 2 | Track objects with constant acceleration through clutter |
| 3 | Match 3-D point clouds without labels |
| 4 | Recover a signed axis permutation, scale and offset on a plate |
| 5 | Align local clocks that are affine modulo 10007 |
| 6 | Route through checkpoints with several constraints |
| 7 | Recover a lost gate schedule (period, phase, span) |
| 8 | Link 23 objects across two registries |
| 9 | Assign eleven instruments to sites at least cost |
| 10 | Pack fifteen items with incompatibilities |
| 11 | Split a graph into two sets of eleven with quotas |
| 12 | Triangulate a convex 56-sided plate at least cost |
| 13 | Align two symbol sequences |
| 14 | Choose items under three budgets |
| 15 | Tile a damaged plate with polyforms |
| 16 | Locate a beacon from four affine survey frames |
| 17 | Find the true common point of a set of 3-D rays |
| 18 | Locate a walk on a map with seven false readings |
| 19 | Match aliases to locations when 11 of 30 observations are false |

Three of the solvers follow. Each takes the decrypted page as its argument. The other pages are not covered in code here.

Page 1 compares tile edges in all four rotations and backtracks over the 7x7 grid from the anchor tile:

```python
import sys, json, base64
import numpy as np
j = json.load(open(sys.argv[1]))
ev = {e['name']: e for e in j['evidence']}
print([(n, [k for k in e if k != 'name']) for n, e in ev.items() if not n.startswith('tiles/')], len(ev))
card = ev['mural-card.json']['json']
T = {}
for n, e in ev.items():
    if n.endswith('.ppm'):
        b = base64.b64decode(e['base64'])
        h = b.split(b'\n', 3)
        w, H = map(int, h[1].split())
        T[n[6:-4]] = np.frombuffer(h[3], np.uint8).reshape(H, w, 3).astype(int)

def edges(a):
    return [a[0, 1:-1], a[1:-1, -1], a[-1, 1:-1][::-1], a[1:-1, 0][::-1]]

O = {}
for t, a in T.items():
    for k in range(4):
        e = edges(np.rot90(a, -k))
        O[t, k] = (e, [x.max() <= 6 for x in e])
keys = list(O)
N = card['size']
th = card['threshold']

def ok(a, b):
    return np.abs(a - b[::-1]).sum() <= th

R = {k: {q for q in keys if q[0] != k[0] and (not O[k][1][1]) and (not O[q][1][3]) and ok(O[k][0][1], O[q][0][3])} for k in keys}
D = {k: {q for q in keys if q[0] != k[0] and (not O[k][1][2]) and (not O[q][1][0]) and ok(O[k][0][2], O[q][0][0])} for k in keys}
print('avg', sum(map(len, R.values())) / len(keys))

def ext(i):
    r, c = divmod(i, N)
    return [r == 0, c == N - 1, r == N - 1, c == 0]

E = [{k for k in keys if [bool(v) for v in O[k][1]] == ext(i)} for i in range(N * N)]
sols = []

def go(i, g, used):
    if i == N * N:
        sols.append(list(g))
        return
    c = E[i]
    if i == 0:
        c = {k for k in c if k[0] == card['anchor']}
    if i % N:
        c = c & R[g[-1]]
    if i >= N:
        c = c & D[g[i - N]]
    for k in c:
        if k[0] not in used:
            go(i + 1, g + [k], used | {k[0]})

go(0, [], frozenset())
print(len(sols), 'solutions')
print(','.join((f'{t}:{k}' for t, k in sols[0])))
```

Page 2 tries every velocity and acceleration within the given bounds and keeps the track that hits the most frames:

```python
import sys, json
j = json.load(open(sys.argv[1]))['evidence'][0]['json']
F = j['frames']
X, Y = j['anchored_position']
V = range(j['velocity_bounds'][0], j['velocity_bounds'][1] + 1)
A = range(j['acceleration_bounds'][0], j['acceleration_bounds'][1] + 1)
S = [(f['tick'], {tuple(p) for p in f['points']}) for f in F]
best = []
for vx in V:
    for vy in V:
        for ax in A:
            for ay in A:
                p = [(X + vx * t + ax * t * (t - 1) // 2, Y + vy * t + ay * t * (t - 1) // 2) for t, _ in S]
                best.append((sum((q in s for q, (_, s) in zip(p, S))), (X, Y, vx, vy, ax, ay), p))
best.sort(reverse=True)
print([b[:2] for b in best[:3]], len(S))
print(','.join(map(str, best[0][1])) + '|' + ';'.join((f'{x},{y}' for x, y in best[0][2])))
```

Page 16 fits each affine survey frame from triples of calibration points, then solves for the beacon from triples of ranges and takes the most common result:

```python
import sys, json, hashlib
from itertools import combinations
from fractions import Fraction as Fr
from collections import Counter
j = json.load(open(sys.argv[1]))['evidence'][0]['json']
M = {}
bad = []

def solve(a, b, c, d, e, f):
    D = a * d - b * c
    return None if D == 0 else (Fr(e * d - b * f, D), Fr(a * f - e * c, D))

for fr in range(4):
    R = [r for r in j['calibration'] if r[1] == fr]
    best = (0,)
    for p, q, r in combinations(R, 3):
        m = []
        for k in (4, 5):
            s = solve(q[2] - p[2], q[3] - p[3], r[2] - p[2], r[3] - p[3], q[k] - p[k], r[k] - p[k])
            if not s or s[0].denominator > 1 or s[1].denominator > 1:
                break
            m.append((int(s[0]), int(s[1]), p[k] - int(s[0]) * p[2] - int(s[1]) * p[3]))
        if len(m) < 2:
            continue
        ap = lambda x, y: tuple((a * x + b * y + c for a, b, c in m))
        bd = [x[0] for x in R if ap(x[2], x[3]) != (x[4], x[5])]
        if len(R) - len(bd) > best[0]:
            best = (len(R) - len(bd), m, bd)
    print(fr, len(R), best[:2])
    M[fr] = best[1]
    bad += best[2]
S = [(i,) + tuple((a * x + b * y + c for a, b, c in M[f])) + (d,) for i, f, x, y, d in j['ranges']]
C = Counter()
for p, q, r in combinations(S, 3):
    g = lambda u: (2 * (u[1] - p[1]), 2 * (u[2] - p[2]), p[3] - u[3] + u[1] ** 2 + u[2] ** 2 - p[1] ** 2 - p[2] ** 2)
    a, b = (g(q), g(r))
    s = solve(a[0], a[1], b[0], b[1], a[2], b[2])
    if s and s[0].denominator == 1 == s[1].denominator:
        C[tuple(map(int, s))] += 1
top = C.most_common(3)
print(top)
x, y = top[0][0]
non = [s[0] for s in S if (s[1] - x) ** 2 + (s[2] - y) ** 2 != s[3]]
print(len(S) - len(non))
a = f"{x},{y}|{','.join(sorted(bad))}|{','.join(sorted(non))}"
print(hashlib.sha256(a.encode()).hexdigest() == j['answer_sha256'])
print(a)
```

### 5. Page 20

Page 20 is plain text and contains only the flag.

## Flag

```
BYPASS_CTF{7h3_r04d_83nd5_70w4rd_h0m3}
```

## Verification and dead ends

Verified:

- The handout stores a SHA-256 for every page, and every decrypted page matches it. This also confirms the token and all 19 answers, since a wrong one would give a wrong key.

Decoys:

- One false distance per target on the charts.
- Several pages include coherent false data, such as the false track on page 2 and the fourteen rays that meet at a decoy point on page 17.

