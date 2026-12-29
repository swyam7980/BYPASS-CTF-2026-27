# The Ladder Tax

Steganography | 150 points

## Challenge

Two exhausted survivors documented the least glamorous part of crossing a ruined city. A Firefly survey team kept the same image as a stack of faulty exposures, with a final route somewhere in the recording.

fyi, these images are ai generated, we ran out of memes xD

Handout: The_Ladder_Tax.png

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `The_Ladder_Tax.png` | Handout, an animated PNG with 129 frames |

## Analysis

The "stack of faulty exposures" is literal. The PNG is an APNG, and subtracting the first frame from the others leaves small red and blue shifts that carry data. The frame delays are labels:

- Frames 1 to 8 have delays 201 to 208. They are eight mixed bit planes containing a manual.
- Frames 9 to 128 are three copies of 40 projections of a hidden 43x43 grid.

The projections form a finite Radon transform with p = 43. Each one sums the grid along lines `x + s*y = v mod 43` for one slope `s`. A complete set has 44 views, and four are missing. The grid is the map for a route puzzle whose answer is a decryption key, and that opens a last lattice problem.

## Solution

The scripts need numpy, Pillow and sympy. They pass intermediate files through a directory `out`.

### 1. Frames and manual

Decode each frame and subtract the baseline. The eight long exposures are Hadamard-mixed, so try sign combinations and keep those that leave a clean two-level image. One plane is a readable manual. XORing two different sets of four planes gives the shards `LDR0` and `LDR1`, which join into a JSON manifest with the rules for everything below.

```python
# usage: python frames.py The_Ladder_Tax.png out/f.npz
import sys, struct, zlib
import numpy as np
from PIL import Image
d = open(sys.argv[1], 'rb').read()
out = sys.argv[2]
p = 8
fr = []
while p < len(d):
    n, = struct.unpack('>I', d[p:p + 4])
    t = d[p + 4:p + 8]
    b = d[p + 8:p + 8 + n]
    p += 12 + n
    if t == b'fcTL':
        fr.append([struct.unpack('>5I2H2B', b), b''])
    elif t == b'IDAT':
        fr[-1][1] += b
    elif t == b'fdAT':
        fr[-1][1] += b[4:]
ims = []
filt = []
for h, z in fr:
    w, ht = (h[1], h[2])
    o = zlib.decompressobj()
    r = o.decompress(z)
    st = w * 3
    assert len(r) == (st + 1) * ht and (not o.unused_data)
    filt.append(bytes((r[i * (st + 1)] for i in range(ht))))
    ihdr = struct.pack('>IIBBBBB', w, ht, 8, 2, 0, 0, 0)
    c = lambda t, b: struct.pack('>I', len(b)) + t + b + struct.pack('>I', zlib.crc32(t + b))
    import io
    ims.append(np.array(Image.open(io.BytesIO(b'\x89PNG\r\n\x1a\n' + c(b'IHDR', ihdr) + c(b'IDAT', z) + c(b'IEND', b'')))))
np.savez_compressed(out, hdr=np.array([h for h, _ in fr]), base=ims[0], a=np.array(ims[1:9]), b=np.array(ims[9:]))
```

```python
# usage: python exposures.py out/f.npz out
import sys, numpy as np
f = np.load(sys.argv[1])
o = sys.argv[2]
B = f['base'].astype(int)
h = f['hdr']
A = f['a'].astype(int) - B[300:476, 64:640]
b = f['b'].astype(int) - B[128:392, 64:136]
da = h[1:9, 5] - 200
db = h[9:, 5]
A = (A[..., 0] // 2)[np.argsort(da)]
bits = (b[:, ::6, ::6, 0] > 0).astype(int)
assert (np.repeat(np.repeat(bits, 6, 1), 6, 2) == (b[..., 0] > 0)).all()
np.savez_compressed(o + '/r.npz', A=A, bits=bits, db=db)
```

```python
# usage: python planes.py out/r.npz out The_Ladder_Tax.png
import sys, numpy as np, itertools, struct, zlib, collections
r = np.load(sys.argv[1])
A = r['A'].astype(int)[:, ::2, ::2]
P = []
for s in itertools.product((1, -1), repeat=8):
    if s[0] < 0:
        continue
    S = np.tensordot(s, A, 1)
    if len(np.unique(abs(S))) == 1:
        P.append(S > 0)
        print(s, np.unique(S), (S > 0).mean())
P = np.array(P)
print(P.shape)
np.save(sys.argv[2] + '/planes.npy', P)
for n in (4,):
    for c in itertools.combinations(range(len(P)), n):
        x = P[list(c)].sum(0) % 2
        for inv in (0, 1):
            for nm, y in (('row', x), ('col', x.T)):
                b = np.packbits(y ^ inv).tobytes()
                i = b.find(b'LDR')
                if i >= 0:
                    print(c, inv, nm, i, b[i:i + 16])
                    open(f"{sys.argv[2]}/ldr{b[i + 3:i + 4].decode('latin1')}.bin", 'wb').write(b[i:])
d = open(sys.argv[3], 'rb').read()
p = 8
fr = []
while p < len(d):
    n, = struct.unpack('>I', d[p:p + 4])
    t = d[p + 4:p + 8]
    b = d[p + 8:p + 8 + n]
    p += 12 + n
    if t == b'fcTL':
        fr.append([struct.unpack('>2I', b[4:12]), b''])
    elif t == b'IDAT':
        fr[-1][1] += b
    elif t == b'fdAT':
        fr[-1][1] += b[4:]
F = []
for (w, h), z in fr:
    q = zlib.decompress(z)
    F.append([q[i * (w * 3 + 1)] for i in range(h)])
import json
json.dump(F[:9], open(sys.argv[2] + '/filters.json', 'w'))
```

```python
# usage: python join.py out
import sys, struct, hashlib
o = sys.argv[1]
s = b''
for i in '01':
    b = open(f'{o}/ldr{i}.bin', 'rb').read()
    n, = struct.unpack('>H', b[4:6])
    x = b[6:6 + n]
    h = b[6 + n:38 + n]
    print(i, n, 'sha(shard)', hashlib.sha256(x).digest() == h, 'sha(tag..)', hashlib.sha256(b[:6 + n]).digest() == h)
    s += x
open(o + '/manifest.json', 'wb').write(s)
print(ascii(s.decode('latin1')))
```

### 2. Projections

The first row of each short frame holds `a` and `b`, and row `j` belongs at position `(a*j + b) mod 43`. After undoing that, a majority vote over the three copies fixes most damage. Where all three copies disagree, the correct pair is the one that brings the view to the common total, 58551.

```python
# usage: python align.py out/r.npz out/m.npz
import sys, numpy as np
r = np.load(sys.argv[1])
bits = r['bits']
db = r['db']
w = (bits * (1 << np.arange(11, -1, -1))).sum(2)
L = sorted(set(db.tolist()))
M = np.zeros((len(L), 43), int)
tie = 0
out = 0
for n, k in enumerate(L):
    rows = np.full((3, 43), -1)
    for q, i in enumerate(np.where(db == k)[0]):
        a, b = divmod(int(w[i, 0]), 64)
        for j in range(43):
            rows[q, (a * j + b) % 43] = w[i, j + 1]
    assert (rows >= 0).all()
    for t in range(43):
        v, c = np.unique(rows[:, t], return_counts=True)
        if c.max() < 2:
            tie += 1
            M[n, t] = -1
            print('tie', k, t, rows[:, t])
        else:
            M[n, t] = v[c.argmax()]
            out += c.max() == 2
print('ties', tie, 'single outliers', out, 'range', M[M >= 0].min(), M.max())
np.savez(sys.argv[2], M=M, L=np.array(L))
```

```python
# usage: python repair.py out/m.npz out/r.npz out
import sys, numpy as np, itertools
z = np.load(sys.argv[1])
r = np.load(sys.argv[2])
M = z['M'].copy()
L = z['L']
bits = r['bits']
db = r['db']
w = (bits * (1 << np.arange(11, -1, -1))).sum(2)
s = [int(x.sum()) for x in M if (x >= 0).all()]
print('sums', sorted(set(s)))
T = max(set(s), key=s.count)
for n, k in enumerate(L):
    u = np.where(M[n] < 0)[0]
    if len(u) == 0:
        continue
    c = np.zeros((3, 43), int)
    for q, i in enumerate(np.where(db == k)[0]):
        a, b = divmod(int(w[i, 0]), 64)
        for j in range(43):
            c[q, (a * j + b) % 43] = w[i, j + 1]
    need = T - M[n][M[n] >= 0].sum()
    sol = [(p, q) for p in c[:, u[0]] for q in c[:, u[1]] if p + q == need]
    if len(sol) != 1:
        print(k, 'solutions', len(sol), need)
    if sol:
        M[n, u] = sol[0]
np.savez(sys.argv[3] + '/m2.npz', M=M, L=L, T=T)
```

### 3. Slope labels

Labels 1 to 7 are slopes 0 to 6 and label 44 is the row sum, but the others are shuffled. The k-th power moment of a view, mod 43, is a polynomial of degree at most k in the slope. Interpolating the moments from the seven known slopes predicts the moments for every other slope, and each unlabelled view matches one of them. The missing slopes are 9, 17, 25 and 36.

```python
# usage: python slopes.py out/m2.npz out/slopes.json
import sys, numpy as np
z = np.load(sys.argv[1])
M = z['M']
L = z['L'].tolist()
p = 43
R = {k: M[i] for i, k in enumerate(L)}
t = range(p)
mom = lambda v, k: sum((pow(j, k, p) * int(v[j]) for j in t)) % p

def interp(xs, ys, x):
    s = 0
    for i, a in enumerate(xs):
        n = d = 1
        for j, b in enumerate(xs):
            if i != j:
                n = n * (x - b) % p
                d = d * (a - b) % p
        s += ys[i] * n * pow(d, -1, p)
    return s % p

xs = list(range(7))
tab = {}
pred = {s: tuple((interp(xs, [mom(R[l + 1], k) for l in xs], s) for k in range(1, 7))) for s in range(p)}
m = dict(((k, k - 1) for k in range(1, 8)))
for k in L:
    if 8 <= k <= 43:
        c = [s for s in range(p) if pred[s] == tuple((mom(R[k], j) for j in range(1, 7)))]
        print(k, c, end=' ')
        m[k] = c[0] if len(c) == 1 else None
print()
lost = sorted(set(range(p)) - set(m.values()))
print('lost slopes', lost, [[mom(R[k], j) for j in range(1, 7)] for k in (1, 2, 44)])
import json
json.dump({'map': m, 'lost': lost}, open(sys.argv[2], 'w'))
```

### 4. The missing views

The manifest points to the PNG scanline filter bytes. Read as base-5 digits, they give 250 exact grid cells. Those anchors and the common total determine the four missing views by least squares, and the 43x43 grid follows.

```python
# final.py, first part. usage: python final.py out
import sys, json, hashlib, hmac, numpy as np
o = sys.argv[1]
J = json.load(open(o + '/manifest.json'))
F = json.load(open(o + '/filters.json'))
S = json.load(open(o + '/slopes.json'))
z = np.load(o + '/m2.npz')
M = z['M']
L = z['L'].tolist()
T = int(z['T'])
p = 43
frd = np.load(o + '/f.npz')['hdr'][:9, 5]
dig = F[0] + [q for i in 1 + np.argsort(frd[1:]) for q in F[i]]
num = lambda d: int(''.join(map(str, d)), 5)
n = num(dig[:4])
an = [divmod(num(dig[4 + 8 * i:12 + 8 * i]), 64) for i in range(n)]
print('anchors', n, len(dig), 'maxpos', max((a for a, _ in an)), 'distinct', len({a for a, _ in an}))
R = {int(k): v for k, v in S['map'].items() if v is not None}
lost = S['lost']
y, x = np.mgrid[:p, :p]
G = np.zeros((p, p), int) - T
for i, k in enumerate(L):
    G += M[i][y] if k == 44 else M[i][(x + R[k] * y) % p]
A = np.zeros((n + 4, 4 * p))
b = np.zeros(n + 4)
for q, (pos, v) in enumerate(an):
    r, c = divmod(pos, p)
    b[q] = 43 * v - G[r, c]
    for i, s in enumerate(lost):
        A[q, i * p + (c + s * r) % p] = 1
for i in range(4):
    A[n + i, i * p:(i + 1) * p] = 1
    b[n + i] = T
g, _, rk, sv = np.linalg.lstsq(A, b, rcond=None)
print('rank', rk, 'of', 4 * p, 'resid', abs(A @ g - b).max(), 'smin', sv[-1], 'nonint', abs(g - g.round()).max())
g = g.round().astype(int)
H = G + sum((g[i * p + (x + s * y) % p] for i, s in enumerate(lost)))
print('div43', (H % 43 == 0).all())
f = H // 43
print('range', f.min(), f.max(), 'anchors ok', all((f.flat[a] == v for a, v in an)))
ok = all(((np.bincount(((x + R[k] * y) % p if k != 44 else y).ravel(), f.ravel(), p) == M[i]).all() for i, k in enumerate(L)))
print('all views ok', ok)
np.save(o + '/cells.npy', f)
```

### 5. The route

The route goes from the top-left to the bottom-right corner under these rules:

- Move one cell right or down, or three cells by ladder where bit 4 or 5 of the cell allows it.
- Use exactly 10 ladders, 4 to the right and 6 down.
- Change direction exactly 22 times.
- The landing stamps must sum to 5 mod 11.
- Minimise the primary cost, then the secondary cost.

Dynamic programming over position, direction, ladder counts, turns and stamp finds the best route. The SHA-256 of the route as compact JSON keys an HMAC-SHA256 stream that decrypts the second stage.

```python
# final.py, second part
INF = 1 << 60
W = 1 << 24
D = {}

def cost(r, c, l):
    v = int(f[r, c])
    k = (r + 1) * (c + 1)
    return ((v % 16 + 4 * l) * W + (131 * r + 197 * c + 53 * v ^ k) % 997, (k ^ v) % 11)

def preds(r, c):
    for d, (dr, dc) in enumerate(((0, 1), (1, 0))):
        for l, m in ((0, 1), (1, 3)):
            a, e = (r - dr * m, c - dc * m)
            if a < 0 or e < 0 or (l and (not f[a, e] >> 4 + d & 1)):
                continue
            yield (d, l, a, e)

def inc(P, d, l, pd, w, st):
    q = P[pd]
    if pd != d:
        q = np.concatenate([np.full((5, 7, 1, 11), INF), q[:, :, :-1]], 2)
    if l and d == 0:
        q = np.concatenate([np.full((1, 7, 23, 11), INF), q[:-1]], 0)
    if l and d == 1:
        q = np.concatenate([np.full((5, 1, 23, 11), INF), q[:, :-1]], 1)
    q = np.roll(q, st, 3)
    return np.where(q < INF, q + w, INF)

def start(d, l, w, st):
    q = np.full((5, 7, 23, 11), INF)
    q[l * (d == 0), l * (d == 1), 0, st] = w
    return q

cnt = {}
for r in range(p):
    for c in range(p):
        N = np.full((2, 5, 7, 23, 11), INF)
        K = np.zeros((2, 5, 7, 23, 11), object if 0 else np.int64)
        for d, l, a, e in preds(r, c):
            w, st = cost(r, c, l)
            for q in [start(d, l, w, st)] if (a, e) == (0, 0) else [inc(D[a, e], d, l, pd, w, st) for pd in (0, 1)]:
                N[d] = np.minimum(N[d], q)
        D[r, c] = N
E = [int(D[42, 42][d, 4, 6, 22, 5]) for d in (0, 1)]
print('best (primary,secondary) by last dir', [divmod(v, W) for v in E])
d = int(np.argmin(E))
cur = (42, 42, d, 4, 6, 22, 5)
val = E[d]
path = []
multi = 0
while True:
    r, c, d, i, j, t, s = cur
    opts = []
    for dd, l, a, e in preds(r, c):
        if dd != d:
            continue
        w, st = cost(r, c, l)
        i2, j2, s2 = (i - l * (d == 0), j - l * (d == 1), (s - st) % 11)
        if i2 < 0 or j2 < 0:
            continue
        if (a, e) == (0, 0):
            if (i2, j2, t, s2) == (0, 0, 0, 0) and val == w:
                opts.append((l, None, 0))
            continue
        for pd in (0, 1):
            t2 = t - (pd != d)
            if t2 >= 0 and D[a, e][pd, i2, j2, t2, s2] == val - w:
                opts.append((l, (a, e, pd, i2, j2, t2, s2), val - w))
    multi += len(opts) > 1
    l, nx, val = opts[0]
    path.append([r, c, l])
    if nx is None:
        break
    cur = nx
path = [[0, 0, 0]] + path[::-1]
print('steps', len(path) - 1, 'ambiguous backtracks', multi)
mat = json.dumps(path, separators=(',', ':')).encode()
key = hashlib.sha256(mat).digest()
ct = bytes.fromhex(J['sealed']['ciphertext'])
ks = b''.join((hmac.new(key, i.to_bytes(4, 'big'), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1)))
pt = bytes((a ^ b for a, b in zip(ct, ks)))
good = hashlib.sha256(pt).hexdigest() == J['sealed']['sha256']
print('SHA256 ok', good)
if good:
    json.dump(path, open(o + '/path.json', 'w'))
if good:
    open(o + '/plain.bin', 'wb').write(pt)
    print(ascii(pt.decode('latin1')))
```

### 6. Hidden number problem

The second stage hides six integers below `p = 2^61 - 1`. It gives 36 linear combinations of them with known multipliers, but only the top 24 bits of each result, and two results are false.

The script picks 20 random samples, builds a lattice, reduces it with LLL and applies Babai's nearest-plane method. If the subset contains no false sample, the candidate also explains the rest. The false samples were numbers 20 and 27. The six integers as JSON key the last ciphertext, which is the flag.

The multipliers are derived from hashes of the first 36 route steps. The script tries several encodings of a step (`V`) and reports the one that works.

```python
# usage: python hnp.py out
import sys, json, hashlib, hmac, random, numpy as np
from sympy import ZZ
from sympy.polys.matrices import DomainMatrix
o = sys.argv[1]
J = json.loads(open(o + '/plain.bin').read())
path = json.load(open(o + '/path.json'))
f = np.load(o + '/cells.npy')
p = 2 ** 61 - 1
Q = J['observed']
cells = path[1:37]
js = lambda x: json.dumps(x, separators=(',', ':')).encode()
V = {'rcl': lambda c: c, 'rc': lambda c: c[:2], 'val': lambda c: int(f[c[0], c[1]]), 'idx': lambda c: c[0] * 43 + c[1]}

def T(v):
    return [[1 + int.from_bytes(hashlib.sha256(js([i + 1, V[v](c), j])).digest()[:8], 'big') % (p - 1) for j in range(6)] for i, c in enumerate(cells)]

def solve6(A, b):
    n = 6
    M = [list(A[i]) + list(b[i]) for i in range(n)]
    for i in range(n):
        k = next((k for k in range(i, n) if M[k][i]))
        M[i], M[k] = (M[k], M[i])
        v = pow(M[i][i], -1, p)
        M[i] = [a * v % p for a in M[i]]
        for k in range(n):
            if k != i and M[k][i]:
                w = M[k][i]
                M[k] = [(a - w * e) % p for a, e in zip(M[k], M[i])]
    return [r[n:] for r in M]

random.seed(1)
ts = {v: T(v) for v in V}
for trial in range(60):
    I = random.sample(range(36), 20)
    for v in V if trial < 25 else V:
        t = ts[v]
        X = [t[i] for i in I]
        inv = solve6(X[:6], [[int(a == b) for b in range(6)] for a in range(6)])
        B = [[int(a == k) for a in range(6)] + [sum((x[j] * inv[j][k] for j in range(6))) % p for x in X[6:]] for k in range(6)]
        B += [[p * int(a == k) for a in range(20)] for k in range(6, 20)]
        R = [[int(e) for e in r] for r in DomainMatrix(B, (20, 20), ZZ).lll().to_Matrix().tolist()]
        Rf = np.array(R, float)
        q, _ = np.linalg.qr(Rf.T)
        q = q.T
        d = (q * Rf).sum(1)
        tg = [Q[i] * 2 ** 37 + 2 ** 36 for i in I]
        w = tg[:]
        for _ in range(3):
            for k in range(19, -1, -1):
                c = round(float(np.dot(q[k], np.array(w, float)) / d[k]))
                if c:
                    w = [a - c * e for a, e in zip(w, R[k])]
        y = [a - e for a, e in zip(tg, w)]
        z = [r[0] for r in solve6(X[:6], [[a % p] for a in y[:6]])]
        m = [sum((a * b for a, b in zip(t[i], z))) % p >> 37 == Q[i] for i in range(36)]
        if sum(m) >= 30:
            print('variant', v, 'trial', trial, 'matches', sum(m), 'outliers', [i + 1 for i in range(36) if not m[i]])
            key = hashlib.sha256(js(z)).digest()
            ct = bytes.fromhex(J['sealed']['ciphertext'])
            ks = b''.join((hmac.new(key, i.to_bytes(4, 'big'), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1)))
            pt = bytes((a ^ b for a, b in zip(ct, ks)))
            print('z', z, 'SHA ok', hashlib.sha256(pt).hexdigest() == J['sealed']['sha256'], ascii(pt.decode('latin1')))
            sys.exit()
print('none')
```

## Flag

`BYPASS_CTF{gr4v17y_h45_n0_jur15d1c710n}`

## Verification and dead ends

- Both manifest shards match their SHA-256 values.
- The rebuilt grid is made of whole numbers, agrees with the anchors and reproduces all the surviving views.
- The second stage and the final plaintext are each checked against a SHA-256 in the challenge data.

The traps are announced in the challenge data itself. The manifest mentions the shuffled labels and the bins where all three copies disagree, and the second-stage text says that two samples are false.

