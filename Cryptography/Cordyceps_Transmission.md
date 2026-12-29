# Cordyceps Transmission

Category: Cryptography. Points: 150.

## Challenge

A terminal recovered from an abandoned Cordyceps research site contains fragments of a Firefly dispatch that never reached its destination. The communication channel suffered repeated failures, leaving damaged symbols and incomplete records throughout the transmission. The sender anticipated some of these failures and built protective measures into the dispatch. Enough of the original information may still survive to recover the report.

The handout is `Cordyceps_Transmission.dat`. It has a short `SPC9` header, a JSON document with 11 damaged records, and an encrypted archive appended after the JSON.

## Analysis

The "protective measures" are error-correcting codes. There are three layers:

1. Eleven error-corrected records, whose combined output is the key to the archive.
2. A polynomial evaluation table over F257 with erasures and wrong values, which gives a 57-byte dispatch.
3. Twenty chained folios. Each of the first 19 holds two puzzles, and their answers are the key to the next folio.

## Solution

### Layer 1: eleven codes

Every record states its code and the maximum number of errors, so each one decodes to a unique value.

| # | Record | Decoding used |
|---|---|---|
| 1 | Extended Hamming | nearest codeword |
| 2 | Binary BCH-like cyclic | nearest codeword, carryless multiplication by the generator |
| 3 | Binary Golay | same, with the Golay generator |
| 4 | Reed Muller first order | nearest codeword |
| 5 | Unstructured binary linear code | nearest codeword from the printed basis |
| 6 | Convolutional transmission | Viterbi over four states |
| 7 | Prime-field evaluation code | interpolate random 14-point samples until at most 5 rows disagree |
| 8 | Quaternary majority | majority vote over seven copies |
| 9 | Product parity tiles | the failing row and column locate the bad bit |
| 10 | Canonical prefix stream | rebuild the canonical code from the lengths |
| 11 | Punctured parity projection | find the only byte matching the surviving parities |

```python
import json, struct, hashlib, hmac, zlib, random, base64, itertools
d = open('Cordyceps_Transmission.dat', 'rb').read()
n = struct.unpack('<I', d[4:8])[0]
j = json.loads(d[8:8 + n])
ct = d[8 + n:]
R = j['records']
par = lambda x: bin(x).count('1') & 1

def b2(s):
    assert len(s) % 8 == 0, len(s)
    return bytes((int(s[i:i + 8], 2) for i in range(0, len(s), 8)))

def clm(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r

def ham(m):
    p = [0] * 9
    for k, q in enumerate((3, 5, 6, 7)):
        p[q] = m >> k & 1
    for q in (1, 2, 4):
        p[q] = sum((p[i] for i in range(1, 8) if i & q)) & 1
    p[8] = sum(p[1:8]) & 1
    return sum((p[i] << i - 1 for i in range(1, 9)))

def lin(r, enc):
    k = r['message_bits']
    cb = [enc(m) for m in range(1 << k)]
    s = ''
    for w in r['words']:
        ds = sorted(((bin(c ^ w).count('1'), m) for m, c in enumerate(cb)))
        assert ds[0][0] <= r['max_errors'] and ds[0][0] != ds[1][0]
        s += format(ds[0][1], f'0{k}b')
    if r['pad_bits']:
        s = s[:-r['pad_bits']]
    return b2(s)

def xb(m, r):
    x = 0
    for i, b in enumerate(r['basis']):
        if m >> i & 1:
            x ^= b
    return x
o = [lin(R[0], ham), lin(R[1], lambda m: clm(m, R[1]['generator'])), lin(R[2], lambda m: clm(m, R[2]['generator'])), lin(R[3], lambda m: sum(((par(m & 31 & x) ^ m >> 5 & 1) << x for x in range(32)))), lin(R[4], lambda m: xb(m, R[4]))]
B = R[5]['bits']
N = len(B) // 2
st = {0: (0, '')}
for t in range(N):
    ns = {}
    for s, (c, p) in st.items():
        for v in (0, 1) if t < N - 2 else (0,):
            z = (s << 1 | v) & 7
            e = (c + (par(z) != B[2 * t]) + (par(z & 5) != B[2 * t + 1]), p + str(v))
            if z & 3 not in ns or e < ns[z & 3]:
                ns[z & 3] = e
    st = ns
o.append(b2(st[0][1][:-2]))
P = 257
rows = R[6]['rows']
rnd = random.Random(1)

def interp(pts):
    k = len(pts)
    M = [[pow(x, i, P) for i in range(k)] + [y] for x, y in pts]
    for i in range(k):
        q = next((r for r in range(i, k) if M[r][i]))
        M[i], M[q] = (M[q], M[i])
        iv = pow(M[i][i], -1, P)
        M[i] = [a * iv % P for a in M[i]]
        for r in range(k):
            if r != i and M[r][i]:
                f = M[r][i]
                M[r] = [(a - f * b) % P for a, b in zip(M[r], M[i])]
    return [r[-1] for r in M]
while 1:
    c = interp(rnd.sample(rows, 14))
    e = sum((sum((a * pow(x, i, P) for i, a in enumerate(c))) % P != y for x, y in rows))
    if e <= 5:
        break
o.append(bytes(c))
o.append(b2(''.join((format(max(range(4), key=w.count), '02b') for w in R[7]['words']))))
s = ''
for T in R[8]['tiles']:
    T = [r[:] for r in T]
    a = [i for i in range(5) if sum(T[i]) & 1]
    b = [i for i in range(5) if sum((r[i] for r in T)) & 1]
    assert (len(a), len(b)) in ((0, 0), (1, 1)), (a, b)
    if a:
        T[a[0]][b[0]] ^= 1
    s += ''.join((str(x) for r in T[:4] for x in r[:4]))
o.append(b2(s))
code = 0
pl = None
cb = {}
for l, y in sorted(((l, y) for y, l in enumerate(R[9]['lengths']) if l)):
    if pl is not None:
        code = code + 1 << l - pl
    pl = l
    cb[format(code, f'0{l}b')] = y
h = ''
cur = ''
for ch in R[9]['bits']:
    cur += ch
    if cur in cb:
        h += '%x' % cb[cur]
        cur = ''
o.append(bytes.fromhex(h))
q = []
for r in R[10]['rows']:
    c = [b for b in range(256) if all((par(b & r['masks'][i]) == v for i, v in r['present']))]
    assert len(c) == 1, c
    q += c
o.append(bytes(q))
```

The outputs are joined and written as lowercase hex. That string is the token for the archive, whose plaintext has a published SHA-256:

```python
tok = b''.join(o).hex()
A = j['archive']
key = hashlib.sha256(tok.encode()).digest()
nn = bytes.fromhex(A['nonce'])
ks = b''.join((hmac.new(key, nn + struct.pack('>I', i), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1)))
pt = zlib.decompress(bytes((a ^ b for a, b in zip(ct, ks))))
assert hashlib.sha256(pt).hexdigest() == A['sha256']
```

### Layer 2: the dispatch

The second layer holds eight blocks of points. Each block is a polynomial of degree at most 7 over F257, with some values erased and exactly five wrong. Interpolate random sets of eight points until no more than five rows disagree. The coefficients of all the blocks, trimmed to 57 bytes, are the dispatch, and its CRC32 is published.

```python
j = json.loads(pt)
C = j['configuration']
out = []
for b in j['blocks']:
    rows = [r for r in b if r[1] is not None]
    while 1:
        c = interp(rnd.sample(rows, 8))
        e = sum((sum((a * pow(x, i, P) for i, a in enumerate(c))) % P != y for x, y in rows))
        if e <= 5:
            break
    out += c
m = bytes(out)[:C['dispatch_bytes']]
assert zlib.crc32(m) == C['dispatch_crc']
```

```
DISPATCH-A836A0D8EB07744711BE21F4D29E8EC2E191732CFEA89A7B
```

### Layer 3: the folios

Folio `i` is zlib data XORed with a SHAKE256 stream. The dispatch opens folio 1. After that the key is the previous folio's answers, in printed order, joined by a newline. `SOLVERS` maps a puzzle name to a function that takes the record and its observations.

```python
SOLVERS = {}

def reg(n):

    def d(f):
        SOLVERS[n] = f
        return f
    return d

def walk(prev):
    for i, b in enumerate(j['archive'], 1):
        ct = base64.b64decode(b)
        x = b'SC' + i.to_bytes(4, 'big') + prev.encode()
        pt = zlib.decompress(bytes((a ^ b for a, b in zip(ct, hashlib.shake_256(x).digest(len(ct))))))
        if not pt.startswith(b'{'):
            return pt
        prev = '\n'.join((SOLVERS[r['record']](r, {o['name']: o.get('json', o) for o in r['observations']}) for r in json.loads(pt)['cryptograms']))
```

Many puzzles give calibration data with a stated number of false entries. The usual approach is to fit a model to a small random sample, count how many rows agree, and keep the model that fits all but the allowed number. The two puzzles of folio 1 show it. Projective Alphabet is a fractional-linear map over F257 with a point at infinity, fitted from three pairs at a time. Interaction Ghost is a linear model with one hidden product term.

```python
import numpy as np
sha = lambda s: hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()

def nullvec(rows, p):
    M = [r[:] for r in rows]
    n = len(M[0])
    piv = []
    r = 0
    for c in range(n):
        q = next((i for i in range(r, len(M)) if M[i][c] % p), None)
        if q is None:
            continue
        M[r], M[q] = (M[q], M[r])
        iv = pow(M[r][c], -1, p)
        M[r] = [x * iv % p for x in M[r]]
        for i in range(len(M)):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(a - f * b) % p for a, b in zip(M[i], M[r])]
        piv.append(c)
        r += 1
    out = []
    for f in range(n):
        if f in piv:
            continue
        v = [0] * n
        v[f] = 1
        for i, c in enumerate(piv):
            v[c] = -M[i][f] % p
        out.append(v)
    return out

@reg('Projective Alphabet')
def f(r, o):
    o = o['observations.json']
    p = o['p']
    pr = o['probes']

    def ap(m, x):
        a, b, c, d = m
        n, e = (a, c) if x == p else ((a * x + b) % p, (c * x + d) % p)
        return p if e == 0 else n * pow(e, -1, p) % p
    for fl in (0, 1):
        Q = [(y, x) if fl else (x, y) for x, y in pr]
        best = (0,)
        for _ in range(5000):
            rows = []
            for x, y in random.sample(Q, 3):
                X = (1, 0) if x == p else (x, 1)
                Y = (1, 0) if y == p else (y, 1)
                rows.append([X[0] * Y[1] % p, X[1] * Y[1] % p, -X[0] * Y[0] % p, -X[1] * Y[0] % p])
            nv = nullvec(rows, p)
            if len(nv) != 1:
                continue
            s = sum((ap(nv[0], x) == y for x, y in Q))
            best = max(best, (s, nv[0]))
        m = best[1]
        t = [ap(m, x) for x in o['target']]
        if max(t) < 256:
            s = bytes(t)
            if sha(s) == o['answer_sha256']:
                return s.decode()

@reg('Interaction Ghost')
def f(r, o):
    o = o['samples.json']
    R = o['rows']
    n = o['features']
    F = np.array([x['features'] for x in R], float)
    y = np.array([x['output'] for x in R], float)
    N = len(R)
    res = set()
    for a, b in itertools.combinations(range(n), 2):
        A = np.column_stack([np.ones(N), F, F[:, a] * F[:, b]])
        for _ in range(80):
            I = np.array([random.sample(range(N), n + 2) for _ in range(50)])
            try:
                c = np.linalg.solve(A[I], y[I][..., None])[..., 0]
            except np.linalg.LinAlgError:
                continue
            c = np.round(c)
            g = np.abs(A @ c.T - y[:, None]) < 0.5
            for k in np.where(g.sum(0) >= N - o['corrupt_rows'])[0]:
                res.add((a, b, tuple((int(v) for v in c[k])), tuple(sorted((R[i]['id'] for i in range(N) if not g[i, k])))))
    if len(res) == 1:
        a, b, c, bad = res.pop()
        return f'{a},{b}|{','.join(map(str, c))}|{','.join(bad)}'
```

With a solver registered for every puzzle type, `print(walk(m.decode()))` runs the chain. The puzzles are:

| Folio | Puzzles |
|---|---|
| 1 | Projective Alphabet; Interaction Ghost |
| 2 | Unglossed Register; Eight-Lane Stegogram |
| 3 | Binary Lattice; Affine Transport |
| 4 | Sheared Codebook; Projection Calc |
| 5 | Exponent Ledger; Rotated Bit Bus |
| 6 | Textile Codec; Archive of Echoes: Broken Directory |
| 7 | Parity-Coupled Permutation; Latent Channel |
| 8 | Feedback Alphabet; Column Cipher |
| 9 | Prism Matrix; Root Register |
| 10 | Anonymous Erasure Rows; Phase Mesh |
| 11 | Carry Cipher; Field of Mirrors |
| 12 | Broken Telegraph: Lost Codebook; Extension Field Bus |
| 13 | Residue Chronicle; Circular Multiplication |
| 14 | Weighted Syntax; Unwritten Parities |
| 15 | Triangular Function; Scarred Inscription |
| 16 | Stripe Morgue; Sequence Alignment |
| 17 | Parity Cathedral: Twin Choirs; Fractional Press |
| 18 | Resonance Kernel; Frozen Recurrence |
| 19 | Numbered Shares; Mixed Radix |

A wrong answer produces a folio that will not inflate, and many puzzles also publish a hash or CRC of the answer. Folio 20 is the flag in plain text.

## Flag

```
BYPASS_CTF{4_wh15p3r_5urv1v3d_7h3_5p0r35}
```
