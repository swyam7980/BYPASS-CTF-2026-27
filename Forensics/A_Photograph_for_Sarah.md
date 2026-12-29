# A Photograph for Sarah

Forensics, 100 points

## Challenge

> Among the belongings left behind in an abandoned house, Joel finds a contact sheet with paired photographs. Several of the exposures look distorted, while others have tiny differences that seem deliberate. Someone used the surviving image record to preserve a message that could not safely be written on paper.

Handout: `A_Photograph_for_Sarah.bmp`. No remote target.

## Analysis

The handout is a 312 x 19, 24-bit BMP. Its pixel data stops at offset `0x45ae`, and a `PHOT4` block of JSON follows.

The image is a contact sheet of eight pairs of 19x19 grayscale panels. Each pair is a reference, a one-column gap, then a "negative". The JSON describes how the negatives are distorted:

- Geometry: each negative moves its pixels with its own invertible affine map mod 19 on `(x, y)`.
- Exposure: brightness becomes `negative = (scale * modified + offset) mod 251`.
- Calibration: a list `[x, y, X, Y]` of pixels that were not modified.
- Readout: at each listed `(x, y)`, the restored pixel minus the reference is `+1` (bit 1) or `-1` (bit 0). The bits, read MSB first across the panels, form a hex token.

The same JSON carries a sealed 21-page `notebook`. Page `n` is decrypted with `key = SHA256(previous_answer || salt)` and a keystream of `HMAC-SHA256(key, u16be(n) || u32be(counter))` blocks, then inflated with zlib and checked against a stored SHA-256. The photo token opens page 1. Pages 1 to 20 are puzzles, and each answer opens the next page. Page 21 is the flag.

## Solution

### 1. Decode the photo token and open the notebook

For each panel, brute-force the geometry rows over `Z_19^3` and `(scale, offset)` mod 251 until they fit every calibration pixel. Both solutions must be unique. Then map each readout pixel back, check that the difference is ±1 and collect the bits.

Run it as `python notebook.py A_Photograph_for_Sarah.bmp [answer1 answer2 ...]`. It prints the token, writes every page it can open to `pageN.bin`, and prints the last one.

```python
import sys, json, itertools, hashlib, hmac, zlib, base64, struct
import numpy as np
from PIL import Image
im = np.array(Image.open(sys.argv[1]).convert('RGB'))[:, :, 0].astype(int)
t = open(sys.argv[1], 'rb').read()[0x45ae:]
j = json.loads(t[10:])
bits = ''
for p in j['panels']:
    o = p['panel'] * 39
    R = im[:, o:o + 19]
    N = im[:, o + 20:o + 39]
    cal = p['calibration']

    def row(k):
        s = [c for c in itertools.product(range(19), repeat=3) if all(((c[0] * q[0] + c[1] * q[1] + c[2] - q[k]) % 19 == 0 for q in cal))]
        assert len(s) == 1, s
        return s[0]
    A, B = (row(2), row(3))
    so = [(s, f) for s in range(1, 251) for f in range(251) if all(((s * int(R[y, x]) + f - int(N[Y, X])) % 251 == 0 for x, y, X, Y in cal))]
    assert len(so) == 1, (p['panel'], so)
    s, f = so[0]
    inv = pow(s, -1, 251)
    for x, y in p['readout']:
        X = (A[0] * x + A[1] * y + A[2]) % 19
        Y = (B[0] * x + B[1] * y + B[2]) % 19
        v = (int(N[Y, X]) - f) * inv % 251
        d = (v - int(R[y, x])) % 251
        assert d in (1, 250), (p['panel'], x, y, d)
        bits += '1' if d == 1 else '0'
tok = int(bits, 2).to_bytes(len(bits) // 8, 'big').hex()
print('ANSWER token', tok)
nb = j['notebook']
salt = bytes.fromhex(nb['salt'])

def dec(pg, prev):
    n = pg['number']
    b = base64.b64decode(pg['body'])
    for sl in (salt, nb['salt'].encode()):
        k = hashlib.sha256(prev.encode() + sl).digest()
        ks = b''.join((hmac.new(k, struct.pack('>HI', n, c), hashlib.sha256).digest() for c in range(len(b) // 32 + 1)))
        try:
            r = zlib.decompress(bytes((a ^ c for a, c in zip(b, ks))))
        except zlib.error:
            continue
        assert hashlib.sha256(r).hexdigest() == pg['sha256']
        return r
prev = [tok] + sys.argv[2:]
for i, a in enumerate(prev):
    r = dec(nb['pages'][i], a)
    if r is None:
        print('FAIL page', i + 1)
        break
    open(f'page{i + 1}.bin', 'wb').write(r)
print(r[:3000] if r else '')
```

### 2. Solve the 20 pages

Each page is JSON with a description, the exact answer format and an `evidence` list. An answer is confirmed when the next page decrypts.

| Page | Puzzle | Page | Puzzle |
|---|---|---|---|
| 1 | rotated/reflected fiducial lattices in plate pairs | 11 | quadratic assignment of 11 instruments to sites |
| 2 | two-plate star field registration | 12 | 3-D point cloud axis/sign/translation fit |
| 3 | robust affine model with alternate-model rows | 13 | row masks and reversed scanlines |
| 4 | 7x7 tile mural edge matching | 14 | PPM calibration film, 4-bit symbols |
| 5 | GF(2) affine encoder with noisy calibration | 15 | shifted scanlines with a mirror decoy |
| 6 | five 3-D survey frames, signed permutations | 16 | LSB parity at ordered fiducials |
| 7 | polynomial-coded stripes over a prime | 17 | ultrametric tree from noisy distances |
| 8 | detector grid with 7 corrupted projections | 18 | polyomino exact cover with holes |
| 9 | affine model with one hidden interaction term | 19 | phase mesh mod p with altered edges |
| 10 | registry matching under axis permutation and signs | 20 | edit-distance repair of inscriptions with CRC32 |

Code for a selection of the pages follows. The other pages are listed by technique only.

Page 5, affine map over GF(2) with noisy calibration. For each output bit, a Walsh-Hadamard transform over all 2^20 input masks finds the mask with the strongest correlation, which tolerates the flipped bits. The resulting 20x20 system is then inverted for the captured words.

```python
import json
import numpy as np
P = json.load(open('page5.bin'))['evidence'][0]['json']
tr = P['traces']
rows = []
for b in range(20):
    a = np.zeros(1 << 20, np.int32)
    for x, y in tr:
        a[x] += 1 - 2 * (y >> b & 1)
    h = 1
    while h < 1 << 20:
        a = a.reshape(-1, 2, h)
        a = np.stack([a[:, 0] + a[:, 1], a[:, 0] - a[:, 1]], 1).ravel()
        h *= 2
    o = np.argsort(-abs(a))[:2]
    rows.append((int(o[0]), int(a[o[0]] < 0)))

def inv(y):
    M = [(m, y >> i & 1 ^ c) for i, (m, c) in enumerate(rows)]
    for col in range(20):
        p = next((i for i in range(col, 20) if M[i][0] >> col & 1))
        M[col], M[p] = (M[p], M[col])
        for i in range(20):
            if i != col and M[i][0] >> col & 1:
                M[i] = (M[i][0] ^ M[col][0], M[i][1] ^ M[col][1])
    return sum((v << i for i, (m, v) in enumerate(M)))
print('ANSWER', ','.join(('%05x' % inv(y) for y in P['capture'])))
```

Page 7, polynomial-coded stripes over F257. Shares are grouped by header. For each group, interpolate a degree-7 polynomial from 8 shares and accept it when exactly two shares disagree. A CRC32 confirms the fragment.

```python
import json, itertools, base64, zlib, struct
from collections import defaultdict
P = 257
G = defaultdict(list)
for e in json.load(open('page7.bin'))['evidence'][1:]:
    b = base64.b64decode(e['base64'])
    G[b[:10]].append((e['name'][7:-4], b[10], struct.unpack('>20H', b[11:51])))

def lag(xs):
    M = [[0] * 8 for _ in range(8)]
    for i, x in enumerate(xs):
        p = [1]
        d = 1
        for m, z in enumerate(xs):
            if m != i:
                p = [((p[k - 1] if k else 0) - z * (p[k] if k < len(p) else 0)) % P for k in range(len(p) + 1)]
                d = d * (x - z) % P
        d = pow(d, -1, P)
        for k in range(8):
            M[k][i] = p[k] * d % P
    return M
out = {}
bad = []
for g, S in G.items():
    n = 0
    for q in itertools.combinations(S, 8):
        M = lag([s[1] for s in q])
        co = [[sum((M[k][i] * q[i][2][c] for i in range(8))) % P for c in range(20)] for k in range(8)]
        b = [s[0] for s in S if any((sum((co[k][c] * pow(s[1], k, P) for k in range(8))) % P != s[2][c] for c in range(20)))]
        if len(b) == 2:
            n = 1
            break
    assert n, (g, len(S))
    f = bytes((v for r in co for v in r))
    L = f[1]
    assert zlib.crc32(f[:2 + L]) == int.from_bytes(f[2 + L:6 + L], 'big'), g
    out[f[0]] = f[2:2 + L].decode()
    bad += b
a = ''.join((out[i] for i in range(len(out)))) + '|' + ','.join(sorted(bad))
print('ANSWER', a)
```

Page 9, linear model with one hidden interaction term. Try every feature pair and fit random 8-row samples, keeping the integer model that matches the most rows. The rows that do not fit are the corrupted ones, and their IDs are part of the answer.

```python
import json, itertools
import numpy as np
P = json.load(open('page9.bin'))['evidence'][0]['json']
R = P['rows']
X = np.array([r['features'] for r in R])
y = np.array([r['output'] for r in R])
rng = np.random.default_rng(0)
best = {}
for a, b in itertools.combinations(range(6), 2):
    A = np.c_[np.ones(len(y), int), X, X[:, a] * X[:, b]]
    for _ in range(4000):
        s = rng.choice(len(y), 8, False)
        try:
            c = np.linalg.solve(A[s].astype(float), y[s])
        except Exception:
            continue
        r = np.round(c).astype(int)
        if abs(r).max() > P['bound']:
            continue
        best[a, b, *map(int, r)] = int((A @ r == y).sum())
top = sorted(best.items(), key=lambda z: -z[1])[:3]
(a, b, *c), n = top[0]
assert len(y) - n == P['corrupt_rows']
A = np.c_[np.ones(len(y), int), X, X[:, a] * X[:, b]]
print('ANSWER', f'{a},{b}|' + ','.join(map(str, c)) + '|' + ','.join(sorted((R[i]['id'] for i in np.flatnonzero(A @ np.array(c) != y)))))
```

Page 18, polyomino exact cover with holes. Each piece has eight orientations and must cover its anchor. Backtrack on the piece with the fewest remaining placements.

```python
import json, hashlib
P = json.load(open('page18.bin'))['evidence'][0]['json']
W, H = (P['width'], P['height'])
B = {(x, y) for x in range(W) for y in range(H)} - {tuple(h) for h in P['holes']}
opt = {}
for i, c in P['pieces'].items():
    a = tuple(P['anchors'][i])
    s = set()
    for f in range(8):
        q = [(-x, y) if f & 1 else (x, y) for x, y in c]
        q = [(x, -y) if f & 2 else (x, y) for x, y in q]
        q = [(y, x) if f & 4 else (x, y) for x, y in q]
        for x, y in q:
            t = frozenset(((u - x + a[0], v - y + a[1]) for u, v in q))
            if t <= B:
                s.add(t)
    opt[i] = s
S = []

def rec(o, sol):
    if not o:
        S.append(sol)
        return
    i = min(o, key=lambda k: len(o[k]))
    for t in o[i]:
        n = {k: [z for z in v if not z & t] for k, v in o.items() if k != i}
        if all(n.values()):
            rec(n, {**sol, i: t})
rec(opt, {})
assert len(S) == 1
print('ANSWER', '|'.join((i + ':' + ','.join((f'{x}.{y}' for x, y in sorted(S[0][i], key=lambda p: (p[1], p[0])))) for i in sorted(S[0]))))
```

Page 20, damaged inscriptions. Take the longest copy of each record, enumerate its neighbours (one insertion or deletion plus one substitution), and keep the string that matches the CRC32 and is within edit distance 2 of every copy.

```python
import json, zlib
P = json.load(open('page20.bin'))['evidence'][0]['json']
A = P['alphabet']
n = P['original_length']
o = []

def ed(a, b):
    r = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        q = [i]
        for k, y in enumerate(b, 1):
            q.append(min(r[k] + 1, q[-1] + 1, r[k - 1] + (x != y)))
        r = q
    return r[-1]
for R in sorted(P['records'], key=lambda r: r['index']):
    c = max(R['copies'], key=len)
    b = {c[:i] + c[i + 1:] for i in range(len(c))} if len(c) > n else {c[:i] + x + c[i:] for i in range(len(c) + 1) for x in A}
    s = {t for d in b for i in range(n) for x in A for t in (d[:i] + x + d[i + 1:],) if zlib.crc32(t.encode()) == R['crc32']}
    s = [t for t in s if all((ed(t, k) <= 2 for k in R['copies']))]
    assert len(s) == 1
    o += s
print('ANSWER', ''.join(o))
```

### 3. Read the flag

The page 20 answer opens page 21, which is the flag in plain text.

## Flag

`BYPASS_CTF{4_m3m0ry_7h3_w0rld_c4nn07_3r453}`

## Notes

- Several pages contain decoys that their own text mentions: decoy fiducial triads on page 1, a coherent alternate model on page 3, a mirror decoy scan on page 15, and corrupted calibration rows on many others. Requiring a unique consistent solution removes them.
- The script tries the salt both as raw bytes and as its hex string. Only one of them inflates.
