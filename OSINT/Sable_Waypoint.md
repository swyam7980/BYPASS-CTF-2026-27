# Sable Waypoint

OSINT | 200 points

## Challenge

A Firefly lookout vanished while mapping the ruins beyond Jackson. A salvaged survey is the only record of the route she took.

Handout: Sable_Waypoint.png

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `Sable_Waypoint.png` | Handout. A survey map with text chunks and 55 private data chunks |

## Analysis

It is filed under OSINT, but the solve does not need an outside source. The whole route is in the PNG.

The image shows a 96x96 colour atlas and six 11x11 plates, A to F. Two `tEXt` chunks explain the layout. `field-record` gives pixel positions, 15 squared distances between plates, the number of faults (1) and the encoding of the dispatch (`B32`). `archive-record` describes the `aSTr` chunks, which are encrypted records chained by their answers.

Each plate matches three places on the atlas equally well, so matching colours cannot settle the position alone. The distances have to break the tie.

## Solution

### 1. Extract the chunks

Walk the PNG chunks, print the two text records and save each `aSTr` payload by its sequence number.

```python
# usage: python chunks.py Sable_Waypoint.png
import sys, struct, os
d = open(sys.argv[1], 'rb').read()
o = 8
i = 0
while o < len(d):
    n, = struct.unpack('>I', d[o:o + 4])
    t = d[o + 4:o + 8]
    b = d[o + 8:o + 8 + n]
    if t == b'tEXt':
        print(b.decode('latin1'), '\n')
    if t == b'aSTr':
        open(f"{struct.unpack('>I', b[:4])[0]:03d}.enc", 'wb').write(b[4:])
        i += 1
    o += 12 + n
    if t == b'IEND':
        break
print(i)
```

### 2. Find the plates

Reduce every atlas cell to its main colour, then slide each plate over the atlas in all eight orientations. The true candidates match 118 of 121 cells. There are three per plate.

```python
# usage: python plates.py Sable_Waypoint.png   (writes grid.npz)
import sys
from PIL import Image
import numpy as np
im = np.array(Image.open(sys.argv[1]).convert('RGB')).astype(int)
ink = (22, 35, 40)
mk = (251, 248, 235)

def dom(c):
    u, n = np.unique(c.reshape(-1, 3), axis=0, return_counts=True)
    return max(((k, tuple(map(int, v))) for v, k in zip(u, n) if tuple(v) not in (ink, mk)))[1]

A = [[dom(im[90 + 10 * r:100 + 10 * r, 35 + 10 * c:45 + 10 * c]) for c in range(96)] for r in range(96)]
pal = sorted({x for r in A for x in r})
print(pal)
A = np.array([[pal.index(x) for x in r] for r in A])
org = [(1020, 112), (1308, 112), (1596, 112), (1020, 438), (1308, 438), (1596, 438)]
P = [np.array([[pal.index(dom(im[y + 25 * r:y + 25 * r + 25, x + 25 * c:x + 25 * c + 25])) for c in range(11)] for r in range(11)]) for x, y in org]
W = np.lib.stride_tricks.sliding_window_view(A, (11, 11))
for i, p in enumerate(P):
    L = []
    for f in (0, 1):
        for k in range(4):
            q = np.rot90(p[:, ::-1] if f else p, k)
            s = (W == q).sum((2, 3))
            for idx in np.argsort(-s.ravel())[:4]:
                r, c = divmod(int(idx), 86)
                L.append((int(s[r, c]), r, c, f, k))
    print('ABCDEF'[i], sorted(L)[::-1][:8])
np.savez('grid.npz', A=A, P=np.array(P))
```

### 3. Choose positions and read the letters

Six plates with three candidates each give 729 combinations. The script counts how many of the 15 distances each one breaks.

The best combination breaks one, which is the single fault the card announces.

Each plate has numbered markers starting at 01. Reading the atlas glyph under each marker in order, plates A to F, gives a base32 string. It decodes to:

```text
DISPATCH-5F3100691AD21B69D9C9035F8BB05A2953848C23088A9C43
```

The marker numbers were read from the image by eye and are the table `M` below, as `number x y`. The script checks that their positions agree with the marker pixels. `R` holds the distances from the `field-record` text, and `order` lists the letters of the 32 distinct glyphs in order of first appearance.

```python
# usage: python dispatch.py Sable_Waypoint.png   (writes dispatch.bin)
import sys, itertools, base64, zlib, hashlib, struct
from PIL import Image
import numpy as np
im = np.array(Image.open(sys.argv[1]).convert('RGB')).astype(int)
ink = (22, 35, 40)
mk = (251, 248, 235)
z = np.load('grid.npz')
A, P = (z['A'], z['P'])
W = np.lib.stride_tricks.sliding_window_view(A, (11, 11))
order = '5WPUROVG674QMESZDJC3LBYKNXAI2HFT'
g = {}

def cell(r, c):
    return (im[90 + 10 * r:100 + 10 * r, 35 + 10 * c:45 + 10 * c] == ink).all(2).tobytes()

for r in range(96):
    for c in range(96):
        k = cell(r, c)
        if k not in g:
            g[k] = order[len(g)]
org = [(1020, 112), (1308, 112), (1596, 112), (1020, 438), (1308, 438), (1596, 438)]
M = ['08 1132 123,02 1257 123,09 1107 148,12 1232 148,05 1232 173,16 1282 198,11 1132 223,04 1157 223,14 1057 248,03 1032 273,07 1032 298,01 1107 298,15 1232 348,10 1257 348,06 1082 373,13 1257 373', '01 1445 123,11 1570 123,12 1320 148,16 1345 173,15 1370 173,13 1445 173,05 1520 198,06 1395 223,09 1520 223,08 1420 248,07 1445 248,02 1470 273,14 1520 273,10 1320 298,04 1395 298,03 1495 323', '03 1733 173,15 1658 198,11 1708 223,07 1758 223,05 1858 223,06 1658 248,10 1808 248,01 1633 273,02 1808 273,08 1633 298,13 1683 323,04 1733 348,12 1808 348,14 1658 373,09 1783 373', '03 1182 449,01 1132 474,10 1157 474,02 1032 499,13 1182 499,06 1232 499,12 1057 574,05 1232 574,14 1032 624,15 1132 624,11 1157 649,09 1082 674,04 1132 674,08 1182 674,07 1057 699', '05 1495 449,15 1445 474,13 1345 499,04 1570 499,01 1420 524,02 1470 524,06 1495 524,12 1395 599,11 1445 599,14 1545 599,10 1320 624,08 1345 649,07 1370 649,03 1495 649,09 1420 674', '10 1858 449,01 1733 499,06 1758 499,15 1833 524,14 1858 549,11 1608 574,08 1658 574,02 1783 574,09 1858 599,07 1608 649,04 1658 649,03 1733 649,13 1858 624,12 1633 699,05 1833 699']
frag = []
for i, (x0, y0) in enumerate(org):
    pos = {}
    for t in M[i].split(','):
        n, x, y = map(int, t.split())
        pos[n] = ((y - y0) // 25, (x - x0) // 25)
    have = {(r, c) for r in range(11) for c in range(11) if (im[y0 + 25 * r:y0 + 25 * r + 25, x0 + 25 * c:x0 + 25 * c + 25] == mk).all(2).sum() > 30}
    assert have == set(pos.values()) and sorted(pos) == list(range(1, len(pos) + 1)), (i, have ^ set(pos.values()))
    idx = np.arange(121).reshape(11, 11)
    L = []
    for f in (0, 1):
        for k in range(4):
            t = lambda q: np.rot90(q[:, ::-1] if f else q, k)
            s = (W == t(P[i])).sum((2, 3))
            T = t(idx)
            for r, c in np.argwhere(s >= 110):
                txt = ''
                for n in sorted(pos):
                    a, b = np.argwhere(T == pos[n][0] * 11 + pos[n][1])[0]
                    txt += g[cell(r + a, c + b)]
                L.append((int(r), int(c), txt))
    frag.append(L)
R = [[0, 5, 5233], [2, 4, 1764], [1, 5, 980], [1, 4, 196], [3, 4, 3332], [0, 4, 6664], [1, 3, 1960], [2, 5, 196], [0, 1, 4900], [1, 2, 1960], [4, 5, 784], [2, 3, 6272], [3, 5, 4900], [0, 2, 4900], [0, 3, 3332]]
S = []
for ch in itertools.product(*frag):
    bad = sum(((ch[a][0] - ch[b][0]) ** 2 + (ch[a][1] - ch[b][1]) ** 2 != d for a, b, d in R))
    S.append((bad, ch))
S.sort()
print([s[0] for s in S[:5]])
t = ''.join((c[2] for c in S[0][1]))
print([c[:2] for c in S[0][1]], t)
disp = base64.b32decode(t + '=' * (-len(t) % 8))
print(disp)
open('dispatch.bin', 'wb').write(disp)
```

### 4. Record chain

```text
plain_n = inflate(cipher_n XOR SHAKE256("SW" || u32be(n) || previous answers))
```

The dispatch opens record 1. Every record up to 54 is an HTML page with two puzzles, and the two answers joined by a line feed key the next. `S` maps a puzzle title to its solver, which gets the puzzle text and the attached JSON files:

```python
import re, json, html, struct, hashlib, zlib
from solvers import S
prev = open('dispatch.bin', 'rb').read()
for n in range(1, 56):
    e = open(f'{n:03d}.enc', 'rb').read()
    ks = hashlib.shake_256(b'SW' + struct.pack('>I', n) + prev).digest(len(e))
    h = zlib.decompress(bytes(a ^ b for a, b in zip(e, ks))).decode()
    arts = re.findall(r'<article>(.*?)</article>', h, re.S)
    if not arts:
        print(n, h)
        break
    A = []
    for a in arts:
        ti = html.unescape(re.search(r'<h2>(.*?)</h2>', a, re.S)[1])
        tx = html.unescape(re.search(r'<pre>(.*?)</pre>', a, re.S)[1])
        js = {x['name']: x['json'] if 'json' in x else x
              for s in re.findall(r'<script[^>]*>(.*?)</script>', a, re.S) for x in json.loads(s)}
        A.append(S[ti](tx, js))
    prev = '\n'.join(A).encode()
```

The two solvers for record 1 are below. Cipher Cages goes to z3. Split Codeword is Berlekamp-Welch decoding of a Reed-Solomon codeword. The rest are not covered in code here.

```python
# solvers.py
import hashlib, itertools
from z3 import *

def chk(d, a):
    h = d.get('answer_sha256')
    if h:
        assert hashlib.sha256(a.encode()).hexdigest() == h, ('sha', a)
    return a

def cages(t, D):
    d = D['cages.json']
    n = d['size']
    X = [Int(f'x{i}') for i in range(n * n)]
    s = Solver()
    for x in X:
        s.add(x >= 1, x <= n)
    for i in range(n):
        s.add(Distinct(X[i * n:i * n + n]), Distinct(X[i::n]))
    for c in d['cages']:
        s.add(Sum([X[k] for k in c['cells']]) == c['sum'])
    for i, v in d['givens']:
        s.add(X[i] == v)
    assert s.check() == sat
    m = s.model()
    r = [m[x].as_long() for x in X]
    s.add(Or([x != v for x, v in zip(X, r)]))
    assert s.check() == unsat
    return chk(d, ''.join(map(str, r)))

def solve_mod(M, p):
    M = [r[:] for r in M]
    n = len(M[0]) - 1
    piv = []
    r = 0
    for c in range(n):
        k = next((i for i in range(r, len(M)) if M[i][c] % p), None)
        if k is None:
            continue
        M[r], M[k] = (M[k], M[r])
        iv = pow(M[r][c], -1, p)
        M[r] = [x * iv % p for x in M[r]]
        for i in range(len(M)):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(a - f * b) % p for a, b in zip(M[i], M[r])]
        piv.append(c)
        r += 1
    if any((all((x % p == 0 for x in q[:-1])) and q[-1] % p for q in M)):
        return None
    x = [0] * n
    for i, c in enumerate(piv):
        x[c] = M[i][-1]
    return x

def codeword(t, D):
    import re
    d = D['observations.json']
    p = d['p']
    O = d['observations']
    W = {w: i for i, w in enumerate('zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen'.split())}
    k = W[re.search('degree-(\\w+)', t).group(1).lower()]
    e = W[re.search('(\\w+) sample residues', t).group(1).lower()]
    M = [[pow(x, i, p) for i in range(k + e)] + [-y * pow(x, i, p) % p for i in range(e)] + [(y * pow(x, e, p) - pow(x, k + e, p)) % p] for x, y in O]
    s = solve_mod(M, p)
    Q = s[:k + e] + [1]
    E = s[k + e:] + [1]
    ev = lambda P, x: sum((c * pow(x, i, p) for i, c in enumerate(P))) % p
    q = [0] * (k + 1)
    R = Q[:]
    for i in range(k, -1, -1):
        q[i] = R[i + e] % p
        for j in range(e + 1):
            R[i + j] = (R[i + j] - q[i] * E[j]) % p
    assert not any(R) and sum((ev(q, x) != y for x, y in O)) <= e
    return chk(d, ','.join((str(x) for x in range(p) if ev(q, x) == 0)))

S = {'Cipher Cages': cages, 'Split Codeword': codeword}
```

| # | Puzzles | # | Puzzles |
|---|---|---|---|
| 1 | Cipher Cages / Split Codeword | 28 | Mutual Preference / Quiet Carrier: Overlapping Frames |
| 2 | Drift Register / Interference Spectrum | 29 | Root Register / Circular Multiplication |
| 3 | Residue Mirror / Lane Permutation | 30 | Two Half-Rounds / Polyform Foundry |
| 4 | Spectrum Card / Threefold Budget | 31 | Factory Interlock / Last Logbook: Anonymous Media |
| 5 | Unglossed Register / Stripe Morgue | 32 | Rotated Bit Bus / Residue Chronicle |
| 6 | Phantom Choir: Detuned Pilot / Resonance Kernel | 33 | Fractional Press / Walking Survey |
| 7 | Twofold Inventory / Single-Pass Itinerary | 34 | Unwritten Parities / Mosaic of Salt: Damaged Tesserae |
| 8 | Projective Alphabet / Trellis Echo | 35 | Balanced Severance / Meridian Ash: Broken Datum |
| 9 | State Echo / Anonymous Landmarks | 36 | State Bus / Matching Vault |
| 10 | Sable Grammar: Fractured Dialects / Triangular Function | 37 | Composite Register / Network Projection |
| 11 | Reservoir Relay / Trajectory Forge | 38 | Prism Matrix / Feedback Cell |
| 12 | Column Cipher / Anonymous Scans | 39 | Sealed Cargo / Ghost Instrument: Coupled Sensors |
| 13 | Interaction Ghost / Projection Calc | 40 | Adjacent Powers / Reordered Alphabet |
| 14 | Ivory Mosaic: Missing Runs / Violet Transit: Curfew Network | 41 | Overlapping Export / Exponent Ledger |
| 15 | Fracture Plane / Anisotropic Survey | 42 | Causal Order / Subset Transcript |
| 16 | Circular Bloom: Repeated Islands / Perspective Survey | 43 | Congruence Matrix / Alias Notebooks |
| 17 | Road Time Audit / Fragmented Seating | 44 | Archive of Echoes: Broken Directory / Blackout Timetable |
| 18 | Sequence Alignment / Scarred Inscription | 45 | Hidden Dendrite / Locked Circuit: Clockwork Labyrinth |
| 19 | Serial Operators / Oblique Datum | 46 | Mixed Radix / Relative Datum |
| 20 | Copper Ledger: Split Settlement / Erased Stripes | 47 | The Twelve Notices / Weighted Syntax |
| 21 | Cold Constellation: Twin Plates / Feedback Alphabet | 48 | Drifted Public Clocks / Sequence Alignment |
| 22 | Glass Orchard: False Plates / Coupled Placement | 49 | Polyform Foundry / Composite Register |
| 23 | Drifted Public Clocks / Latent Channel | 50 | Threefold Budget / Road Time Audit |
| 24 | Black Pendulum: Phantom Clock / Serpentine Film | 51 | Weighted Syntax / Red Dispatch: Shared Rig |
| 25 | Red Dispatch: Shared Rig / Line of Sight | 52 | Ivory Mosaic: Missing Runs / Serial Operators |
| 26 | Numbered Shares / Carry Cipher | 53 | Anonymous Scans / Hidden Dendrite |
| 27 | Signed Road Register / Phase Mesh | 54 | Serpentine Film / Scarred Inscription |

Record 55 is the flag.

## Flag

`BYPASS_CTF{sable_waypoint_8b7d50e9025cd3bed12be7d41c92d9e6}`

## Verification and dead ends

- Fourteen of the 15 distances fit, and the one failure matches the stated fault count.
- The dispatch decrypts record 1 to readable HTML, and each later record inflates only with the right answers before it.

The false plate positions are the main decoy. They match the atlas as well as the real ones do.

One trap sits in "Fragmented Seating" (record 17). Its `before` entries carry a placeholder value of 0, but they still mean `a < b`.
