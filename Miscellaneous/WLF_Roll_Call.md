# WLF Roll Call

Miscellaneous | 150 points

## Challenge

Author: jasuskixd

The remains of a WLF settlement contain a fragmented roll call that was never completed. Different districts preserved their own observations about residents, assignments and living arrangements, but much of the original register is missing. Bringing the district records together may reveal the identities and arrangements that someone deliberately concealed.

Handout: WLF_Roll_Call.csv

Flag format: `BYPASS_CTF{...}`

## Files

- `WLF_Roll_Call.csv` (about 370 KB): plain-text and encrypted rows. It holds a chain of puzzle pages and an attached encrypted archive.

## Analysis

The "district records" are logic puzzles in two layers. In the first, 35 puzzles are chained: the answer to one is the key to the next. The last page is a token that opens the attached archive, which is another CSV with 18 more records of two puzzles each.

## Solution

### 1. Layer 1: 35 logic puzzles

The key for a page is the SHA-256 of the previous answer as compact JSON. The keystream is BLAKE2b in counter mode. `openpage` returns the page if its digest matches, so it also tests candidate answers when a solver returns more than one. Page 1 is the plain-text `district` row of the CSV, and page `N+1` is opened with `openpage(json.loads(rows[N+2][2]), answer_N)`:

```python
# chain.py
import csv, json, sys, hashlib, struct
csv.field_size_limit(10 ** 9)

def load(p):
    return list(csv.reader(open(p, encoding='utf-8')))

def canon(o):
    return json.dumps(o, separators=(',', ':'), ensure_ascii=True).encode()

def openpage(rec, result):
    n = bytes.fromhex(rec['nonce'])
    c = bytes.fromhex(rec['ciphertext'])
    for sk in (0, 1):
        k = hashlib.sha256(json.dumps(result, separators=(',', ':'), ensure_ascii=True, sort_keys=bool(sk)).encode()).digest()
        s = b''.join((hashlib.blake2b(n + struct.pack('>I', i), key=k, digest_size=32).digest() for i in range(len(c) // 32 + 1)))
        p = bytes((a ^ b for a, b in zip(c, s)))
        if hashlib.sha256(p).hexdigest() == rec['digest']:
            return p
    return None
```

About half of the solvers use z3, with these helpers:

```python
# lib.py
from z3 import *
from itertools import *

def grid(R, C, lo, hi, s, name='x'):
    X = [[Int(f'{name}_{i}_{j}') for j in range(C)] for i in range(R)]
    for r in X:
        for v in r:
            s.add(v >= lo, v <= hi)
    return X

def latin(s, X):
    for r in X:
        s.add(Distinct(r))
    for c in zip(*X):
        s.add(Distinct(list(c)))

def ev(m, x):
    if isinstance(x, (list, tuple)):
        return [ev(m, y) for y in x]
    v = m.eval(x, model_completion=True)
    return is_true(v) if is_bool(v) else v.as_long()

def flat(x):
    return [z for y in x for z in flat(y)] if isinstance(x, (list, tuple)) else [x]

def sols(s, X, k=5):
    out = []
    while len(out) < k and s.check() == sat:
        g = ev(s.model(), X)
        out.append(g)
        s.add(Or([a != b for a, b in zip(flat(X), flat(g))]))
    print('solutions', len(out))
    return out
```

| Pages | Puzzle types |
|---|---|
| 1 to 5 | Skyscrapers, inequality Latin square, binary board, star battle, rectangle partition |
| 6 to 10 | Minesweeper, tents, truth tellers and liars, digit guessing, base-8 word sums |
| 11 to 15 | Row and column identifiers, battleships, bridges, mirror paths, kakuro |
| 16 to 20 | Loop drawing, queens, domino tiling, king-move number path, arithmetic cages |
| 21 to 25 | Paired attributes, modular colours, diagonal Sudoku, nonogram, Latin square with adjacency marks |
| 26 to 30 | Latin square with pair sums, five-person identity grid, three-colour mosaic, rank comparisons, lamp placement |
| 31 to 35 | Duplicate shading, locker sums, neighbourhood counts, line offsets, parity witnesses |

Four of them in code, with `d` as the `data` field of the page. Pages 2, 7 and 14 also need `from lib import *`. The rest are not covered in code here.

Page 1, skyscrapers. The visible counts are turned into lists of allowed permutations per line:

```python
import json
from itertools import permutations
from z3 import *
d = json.load(open('p1.json'))['data']
n = 6
X = [[Int(f'x{i}{j}') for j in range(n)] for i in range(n)]

def vis(p):
    m = c = 0
    for v in p:
        if v > m:
            m = v
            c += 1
    return c

P = [(p, vis(p), vis(p[::-1])) for p in permutations(range(1, 7))]
s = Solver()

def line(L, a, b):
    s.add(Or([And([L[k] == p[k] for k in range(n)]) for p, u, v in P if a in (None, 0, u) and b in (None, 0, v)]))

for i in range(n):
    line(X[i], d['left'][i], d['right'][i])
    line([X[r][i] for r in range(n)], d['top'][i], d['bottom'][i])
for r, c, v in d['givens']:
    s.add(X[r][c] == v)
out = []
while s.check() == sat and len(out) < 20:
    m = s.model()
    g = [[m[X[i][j]].as_long() for j in range(n)] for i in range(n)]
    out.append(g)
    s.add(Or([X[i][j] != g[i][j] for i in range(n) for j in range(n)]))
print(out)
```

Page 2, inequality Latin square:

```python
s = Solver()
X = grid(6, 6, 1, 6, s)
latin(s, X)
for r, c, l in d['horizontal']:
    s.add(X[r][c] < X[r][c + 1] if l else X[r][c] > X[r][c + 1])
for r, c, l in d['vertical']:
    s.add(X[r][c] < X[r + 1][c] if l else X[r][c] > X[r + 1][c])
for r, c, v in d['givens']:
    s.add(X[r][c] == v)
print(sols(s, X))
```

Page 7, tents. Brute force over the free cells next to each tree:

```python
N = d['size']
T = [tuple(t) for t in d['trees']]
F = {tuple(t) for t in d['forbidden']} | set(T)
o = set()
for ch in product(*[[(r + a, c + b) for a, b in ((0, 1), (1, 0), (0, -1), (-1, 0)) if 0 <= r + a < N and 0 <= c + b < N and ((r + a, c + b) not in F)] for r, c in T]):
    if len(set(ch)) < len(T):
        continue
    if any((max(abs(a - x), abs(b - y)) < 2 for (a, b), (x, y) in combinations(ch, 2))):
        continue
    if [sum((r == i for r, _ in ch)) for i in range(N)] == d['row_counts'] and [sum((c == i for _, c in ch)) for i in range(N)] == d['col_counts']:
        o.add(tuple(sorted(ch)))
print(o)
```

Page 14, mirror paths. Brute force over the mirror orientations, tracing every probe:

```python
N = d['size']
M = [tuple(m) for m in d['mirrors']]
V = [(0, 1), (1, 0), (0, -1), (-1, 0)]
o = []

def run(p, B):
    r, c, k = p
    n = 0
    seen = set()
    while 1:
        r += V[k][0]
        c += V[k][1]
        n += 1
        if not (0 <= r < N and 0 <= c < N):
            return [r, c, n]
        if (r, c) in B:
            k = k ^ 1 if B[r, c] else 3 - k
        if (r, c, k) in seen:
            return [-9, -9, n]
        seen.add((r, c, k))

for bits in product((0, 1), repeat=len(M)):
    if any((bits[a] != b for a, b in d['fixed'])):
        continue
    B = dict(zip(M, bits))
    if all((run(p, B) == q for p, q in d['probes'])):
        o.append(list(bits))
print(o)
```

### 2. Open the archive

Page 36 is an ASCII token. Its SHA-256 is the key for an HMAC-SHA256 keystream, and the result is zlib data:

```python
# usage: python archive.py WLF_Roll_Call.csv p36.json layer2.csv
import sys, json, base64, hmac, hashlib, zlib, struct
from chain import load
R = load(sys.argv[1])
t = open(sys.argv[2], 'rb').read()
m = json.loads([r for r in R if r[0] == 'archive'][0][2])
c = base64.b64decode(''.join((r[2] for r in sorted((r for r in R if r[0] == 'archive_data'), key=lambda r: int(r[1])))))
for tok in (t, t.strip(), t.strip(b'"')):
    k = hashlib.sha256(tok).digest()
    n = bytes.fromhex(m['nonce'])
    s = b''.join((hmac.new(k, n + struct.pack('>I', i), hashlib.sha256).digest() for i in range(len(c) // 32 + 1)))
    try:
        dec = zlib.decompressobj()
        p = dec.decompress(bytes((a ^ b for a, b in zip(c, s))), 50000000)
    except zlib.error as e:
        print(e)
        continue
    print(len(p), m['bytes'], hashlib.sha256(p).hexdigest() == m['sha256'])
    open(sys.argv[3], 'wb').write(p)
    break
```

### 3. Layer 2: 18 double records

A Sudoku in the CSV has digits that select glyphs, which spell a `DISPATCH` token:

```python
# usage: python l2open.py layer2.csv
import sys, json
from lib import *
from chain import load
R = load(sys.argv[1])
s = Solver()
X = grid(9, 9, 1, 9, s)
latin(s, X)
for a in (0, 3, 6):
    for b in (0, 3, 6):
        s.add(Distinct([X[a + i][b + j] for i in range(3) for j in range(3)]))
for r in R:
    if r[0] == 'grid':
        for c, ch in enumerate(r[2]):
            if ch != '0':
                s.add(X[int(r[1])][c] == int(ch))
g = sols(s, X)
for G in g:
    t = ''.join((q[G[a][b] - 1] for a, b, q in (json.loads(r[2]) for r in sorted((r for r in R if r[0] == 'glyph'), key=lambda r: int(r[1])))))
    print(t)
```

The records are then decrypted with SHAKE256 over `WC`, the record number and `prev`. `prev` is the token first, then the two previous answers joined by a line feed:

```python
# usage: python l2step.py layer2.csv SEQ prevfile outfile
import sys, base64, hashlib, struct, zlib
from chain import load
R = load(sys.argv[1])
q = int(sys.argv[2])
prev = open(sys.argv[3], 'rb').read()
P = sorted(((int(r[1].split(':')[1]), r[2]) for r in R if r[0] == 'archive' and int(r[1].split(':')[0]) == q))
c = base64.b64decode(''.join((x for _, x in P)))
s = hashlib.shake_256(b'WC' + struct.pack('>I', q) + prev).digest(len(c))
p = zlib.decompressobj().decompress(bytes(a ^ b for a, b in zip(c, s)), 50_000_000)
open(sys.argv[4], 'wb').write(p)
```

| Record | Puzzles |
|---|---|
| 1 | State Bus; Scarred Inscription |
| 2 | Sealed Cargo; Cipher Cages |
| 3 | Fragmented Seating; Single-Pass Itinerary |
| 4 | Walking Survey; Blackout Timetable |
| 5 | Twofold Inventory; Alias Notebooks |
| 6 | Interference Spectrum; Balanced Severance |
| 7 | Factory Interlock; Matching Vault |
| 8 | Ivory Mosaic: Missing Runs; Mosaic of Salt: Damaged Tesserae |
| 9 | Copper Ledger: Split Settlement; Threefold Budget |
| 10 | Unglossed Register; Drift Register |
| 11 | Cold Constellation: Twin Plates; Sable Grammar: Fractured Dialects |
| 12 | Mutual Preference; Causal Order |
| 13 | Locked Circuit: Clockwork Labyrinth; Red Dispatch: Shared Rig |
| 14 | Hidden Dendrite; Meridian Ash: Broken Datum |
| 15 | Adjacent Powers; Anisotropic Survey |
| 16 | Reservoir Relay; Coupled Placement |
| 17 | Polyform Foundry; Weighted Syntax |
| 18 | Relative Datum; Sequence Alignment |

Each decrypted record is a CSV with the columns `name`, `specification` and `observations`. As an example, both puzzles of record 6 are small searches. Interference Spectrum colours a graph with four colours at least cost by branch and bound, and Balanced Severance enumerates partitions:

```python
from itertools import combinations
import csv, json, sys
csv.field_size_limit(10**9)
r = [{o['name']: o.get('json', o) for o in json.loads(x['observations'])}
     for x in csv.DictReader(open(sys.argv[1], encoding='utf-8', newline=''))]
d = r[0]['spectrum-graph.json']
C = d['costs']
n = len(C)
N = [[] for _ in C]
for a, b in d['edges']:
    N[max(a, b)].append(min(a, b))
lb = [0] * (n + 1)
for i in range(n - 1, -1, -1):
    lb[i] = lb[i + 1] + min(C[i])
best = [10 ** 9, None]

def rec(p, c):
    i = len(p)
    if c + lb[i] >= best[0]:
        return
    if i == n:
        best[:] = [c, p]
        return
    for k in range(4):
        if all((p[j] != k for j in N[i])):
            rec(p + [k], c + C[i][k])

rec([], 0)
a = f'{best[0]}|' + ''.join(map(str, best[1]))
d = r[1]['partition.json']
b = None
Q = [(set(q['vertices']), q['left_count']) for q in d['quotas']]
for c in combinations(range(1, d['vertices']), d['left_size'] - 1):
    S = {0, *c}
    if any((len(S & q) != k for q, k in Q)):
        continue
    t = (sum((w for x, y, w in d['edges'] if (x in S) != (y in S))), (0,) + c)
    if b is None or t < b:
        b = t
print(a)
print(f'{b[0]}|' + ','.join(map(str, b[1])))
```

The remaining layer 2 solvers are not covered here.

Record 19 is the flag in UTF-8.

## Flag

```
BYPASS_CTF{3v3ry_m1551n9_f4c3_m4773r3d}
```

## Verification

Verified:

- Each page in layer 1 has a stored digest, checked before the page is accepted. Every step passed.
- The decompressed archive matches the size and SHA-256 in its own row.
- Records in layer 2 only decompress when the previous answers are correct.

