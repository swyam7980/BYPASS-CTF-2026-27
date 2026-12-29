# Mercy's Last Resonance

Category: Forensics. Points: 150.

## Challenge

In the ruined corridors of Saint Mary's Hospital, a Firefly recorder preserves a sequence of damaged diagnostic sweeps. Its technicians recorded an experiment in the relationships between their original signals before sealing a final message. The surviving recording is all that remains. Recover what the waves remember.

The handout is `Mercys_Last_Resonance.wav`, a 24 kHz stereo 16-bit recording of about 21 MB.

## Analysis

The two stereo channels are the real and imaginary parts of one complex signal. The recording has two parts. The first is a modem transmission that carries a JSON document. The second is a set of measurements that this JSON explains.

The JSON describes 24 banks. In each bank, eight frequency sweeps were mixed together and recorded by ten receivers. The "relationships between their original signals" are the differences between the sweeps' frequency polynomials. Only certain pairs have a difference with the right factors, and those pairs provide the keys for three nested envelopes.

## Solution

### 1. Demodulate the JSON

Symbols are 96 samples long. There are 257 possible symbols, each with its own start frequency and slope. Correlate every symbol against all 257 templates and against their conjugates, since some frames are flipped.

The audio holds 980 frames of 35 symbols: a pilot, two symbols for the frame number, and 32 data symbols. The data symbols are a Reed-Solomon style code over F257 with 24 message values, decoded with Berlekamp-Welch for up to four errors. Sorting the frames and inflating the bytes gives the JSON.

```python
import numpy as np, json, zlib, hashlib, hmac, itertools
from collections import defaultdict
P = 257
raw = np.fromfile('Mercys_Last_Resonance.wav', dtype='<i2', offset=1082).reshape(-1, 2).astype(float)
z = raw[:, 0] + 1j * raw[:, 1]
N = 980 * 35 * 96
s = z[:N].reshape(-1, 96)
n = np.arange(96)
T = []
for v in range(257):
    a, b = divmod(v, 17)
    inc = 2 * np.pi * (700 + 320 * a + 250 * b * n / 96) / 24000
    T.append(np.exp(1j * np.r_[0, np.cumsum(inc)[:-1]]))
T = np.array(T)
c1 = abs(s @ T.conj().T)
c2 = abs(s.conj() @ T.conj().T)
m1 = c1.max(1).reshape(980, 35)
m2 = c2.max(1).reshape(980, 35)
flip = m2.sum(1) > m1.sum(1)
sym = np.where(np.repeat(flip, 35), c2.argmax(1), c1.argmax(1)).reshape(980, 35)
idx = sym[:, 1] + 257 * sym[:, 2]

def solve(A, b):
    A = [list(map(int, r)) + [int(y)] for r, y in zip(A, b)]
    R = len(A)
    C = len(A[0]) - 1
    r = 0
    pv = []
    for c in range(C):
        p = next((i for i in range(r, R) if A[i][c] % P), None)
        if p is None:
            continue
        A[r], A[p] = (A[p], A[r])
        iv = pow(A[r][c], -1, P)
        A[r] = [x * iv % P for x in A[r]]
        for i in range(R):
            if i != r and A[i][c]:
                f = A[i][c]
                A[i] = [(x - f * y) % P for x, y in zip(A[i], A[r])]
        pv.append(c)
        r += 1
    if any((row[C] for row in A[r:])):
        return None
    x = [0] * C
    for i, c in enumerate(pv):
        x[c] = A[i][C]
    return x
pw = [[pow(x, k, P) for k in range(32)] for x in range(1, 33)]

def rs(y):
    # Q(x)=y E(x), E monic deg4
    A = [pw[i][:28] + [-int(y[i]) * pw[i][k] % P for k in range(4)] for i in range(32)]
    s = solve(A, [int(y[i]) * pw[i][4] % P for i in range(32)])
    if s is None:
        return (None, 99)
    Q = s[:28]
    Ev = s[28:] + [1]
    q = [0] * 24
    for i in range(23, -1, -1):
        q[i] = Q[i + 4]
        for j in range(5):
            Q[i + j] = (Q[i + j] - q[i] * Ev[j]) % P
    if any(Q):
        return (None, 99)
    e = sum((sum((a * b for a, b in zip(q, pw[i]))) % P != y[i] for i in range(32)))
    return (q, e)
out = {}
for i in range(980):
    out[int(idx[i])] = rs(sym[i, 3:])[0]
b = [c for i in range(980) for c in out[i]]
J = json.loads(zlib.decompress(bytes((x & 255 for x in b))[:23514]))
```

### 2. Separate the sources

The remaining audio is 240 passes of 8369 frames (24 banks, 10 receivers). Each pass has an unknown delay, and its channels may be swapped or inverted.

1. Find the 11-sample sync pattern to undo the delay and wiring.
2. Read the bank and receiver numbers after the sync.
3. Take the mixing matrices from the calibration impulses by majority vote of three copies.
4. Solve for the eight sources one sample at a time, skipping erased samples and subtracting the two delayed taps.

The source samples are integers, so rounding the solution removes numerical error.

```python
sync = np.array(J['acquisition']['sync_iq'])
raw = raw.astype(np.int64)[3292800:]
Ms = np.zeros((24, 3, 10, 8), complex)
Y = np.zeros((24, 10, 8192), complex)
W = [(sw, a, b) for sw in (0, 1) for a in (1, -1) for b in (1, -1)]
for k in range(240):
    p = raw[k * 8369:(k + 1) * 8369]
    hits = []
    for lag in range(33):
        for sw, a, b in W:
            q = p[lag:lag + 13]
            q = (q[:, ::-1] if sw else q) * [a, b]
            if (q[:11] == sync).all():
                hits.append((lag, sw, a, b, q[11], q[12]))
    lag, sw, a, b, A, B = hits[0]
    bk = int((A[0] - 1000) / 73)
    r = int((-700 - A[1]) / 41)
    e = (abs(p[lag:lag + 8325]) >= 32767).all(1)
    q = (p[lag:lag + 8325][:, ::-1] if sw else p[lag:lag + 8325]) * [a, b]
    c = q[:, 0] + 1j * q[:, 1]
    cal = c[13:133].reshape(8, 3, 5)
    med = np.zeros((8, 5), complex)
    for s in range(8):
        for i in range(3):
            if sum(((cal[s, i] == cal[s, j]).all() for j in range(3))) >= 2:
                med[s] = cal[s, i]
                break
    Ms[bk, :, r] = med[:, :3].T
    y = c[133:].copy()
    y[e[133:]] = np.nan
    Y[bk, r] = y
Ms /= 2500
S = np.zeros((24, 8, 8192), complex)
for b in range(24):
    M0, M1, M2 = Ms[b]
    p1 = p2 = np.zeros(8, complex)
    ok = ~np.isnan(Y[b])
    for n in range(8192):
        o = ok[:, n]
        sr = np.round(np.linalg.pinv(M0[o]) @ (Y[b][o, n] - M1[o] @ p1 - M2[o] @ p2))
        S[b, :, n] = sr
        p2 = p1
        p1 = sr
```

### 3. Fit the frequency polynomials

For each source, measure the phase steps and fit the integer coefficients of the frequency polynomial. The clock setting `ck` and denominator `rho` are shared by a bank, so try each option and keep the best fit.

```python
N = 8192
x = np.arange(N) / N
L = np.array([1, 16, 256, 4096])

def segs(live):
    d = np.diff(np.r_[0, live.astype(int), 0])
    return [(a, b) for a, b in zip(np.where(d == 1)[0], np.where(d == -1)[0]) if b - a > 30]
vec = []
for b in range(24):
    deg = 2 if b < 8 else 3
    res = []
    for rho in [0] if b < 16 else [1, 2, 3]:
        for ck in range(-3, 4):
            u = x + ck * x * (1 - x) / 16
            den = 1 + rho * u / 4
            cs = []
            tot = 0
            for s in range(8):
                z = S[b, s]
                H = []
                T = []
                for a, e in segs(z != 0):
                    ph = np.r_[0, np.cumsum(np.angle(z[a + 1:e] * z[a:e - 1].conj()))]
                    B = np.array([np.r_[0, np.cumsum((u ** k / den)[a:e - 1])] for k in range(deg + 1)]).T * 2 * np.pi / 24000 * L[:deg + 1]
                    w = abs(z[a:e])
                    w = w / w.sum()
                    H.append((B - w @ B) * w[:, None] ** 0.5)
                    T.append((ph - w @ ph) * w ** 0.5)
                H = np.vstack(H)
                T = np.concatenate(T)
                sc = np.linalg.norm(H, axis=0)
                c = np.linalg.lstsq(H / sc, T, rcond=None)[0] / sc
                r = np.round(c)
                tot += ((H @ r - T) ** 2).sum()
                cs.append(tuple((int(v) for v in r * L[:deg + 1])))
            res.append((tot, rho, cs))
    res.sort(key=lambda t: t[0])
    vec.append(res[0][1:])
```

### 4. Find the route

Look for pairs whose difference is `g*product(16*u-r)`, which gives four valid pairs per bank. One pair per bank has to form a route from node 2 to node 1 that matches two checksums (18769 mod 65521 and 31463 mod 65519). Extending partial routes bank by bank grows too large, so meet in the middle with 12 banks from each end. The serialized route is the key for the first envelope, which publishes a SHA-256 of its plaintext.

```python
edges = []
for b, (rho, cs) in enumerate(vec):
    mode = 'QCR'[b // 8]
    E = []
    for p, q in itertools.combinations(cs, 2):
        p, q = sorted((p, q))
        d = [y - z for y, z in zip(p, q)]
        for g in range(3, 10) if mode == 'Q' else range(1, 4):
            for rt in itertools.product(range(1, 5), *([] if mode == 'Q' else [range(5, 12)]), range(12, 16)):
                po = np.poly1d([1])
                for r in rt:
                    po = po * np.poly1d([16, -r])
                co = [int(v) * g for v in po.c[::-1]]
                if d == co or d == [-v for v in co]:
                    I = (np.poly1d(rt, True) * g).integ()
                    ar = 12 * sum((abs(I(j) - I(i)) for i, j in zip(rt, rt[1:])))
                    assert abs(ar - round(ar)) < 1e-05
                    E.append([b, mode, rho, list(p), list(q), rt[0] - 1, rt[-1] - 12, g - 3 if mode == 'Q' else rt[1] - 5, g, int(round(ar))])
    edges.append(E)
P1, P2 = (65521, 65519)

def h(b, e):
    return (e[9], (b + 1) * (e[9] + 19 * e[7] + 7 * e[8] + 11 * e[5] + 13 * e[6]))
F = [(2, 0, 0, ())]
for b in range(12):
    F = [(e[6], (x1 + h(b, e)[0]) % P1, (x2 + h(b, e)[1]) % P2, p + (i,)) for nd, x1, x2, p in F for i, e in enumerate(edges[b]) if e[5] == nd]
B = [(1, 0, 0, ())]
for b in range(23, 11, -1):
    B = [(e[5], (x1 + h(b, e)[0]) % P1, (x2 + h(b, e)[1]) % P2, (i,) + p) for nd, x1, x2, p in B for i, e in enumerate(edges[b]) if e[6] == nd]
D = defaultdict(list)
for nd, x1, x2, p in F:
    D[nd, x1, x2].append(p)
sol = [[edges[b][i] for b, i in enumerate(q + p)] for nd, x1, x2, p in B for q in D.get((nd, (18769 - x1) % P1, (31463 - x2) % P2), [])]
js = lambda o: json.dumps(o, separators=(',', ':')).encode()

def unseal(key, env):
    k = hashlib.sha256(js(key)).digest()
    ct = bytes.fromhex(env['ciphertext_hex'])
    ks = b''.join((hmac.new(k, i.to_bytes(4, 'big'), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1)))
    pt = bytes((a ^ c for a, c in zip(ct, ks)))
    return pt if hashlib.sha256(pt).hexdigest() == env['plaintext_sha256'] else None
audit = json.loads(next((p for p in (unseal(list(m), J['sealed_audit']) for m in sol) if p)))
```

### 5. Solve the phase audit

The audit asks for one sweep per bank so that the total weight of disagreeing rows is as small as possible (the stated minimum is 48). Rows link only banks one or two apart, so dynamic programming over the last two choices is enough. The chosen sweeps and their partners form the second key.

```python
P = audit
C = [sorted(cs) for _, cs in vec]

def pr(b, i, x, m):
    c = C[b][i]
    d = len(c) - 1
    return sum((v * x ** k * 16 ** (d - k) for k, v in enumerate(c))) % m
ops = {'sum': lambda x, y: x + y, 'difference': lambda x, y: x - y, 'product': lambda x, y: x * y, 'sum_twice': lambda x, y: x + 2 * y}
W = {}
for r in P['rows']:
    l, q, m = (r['left_bank'], r['right_bank'], r['modulus'])
    t = W.setdefault((l, q), np.zeros((8, 8), int))
    for i in range(8):
        for j in range(8):
            t[i, j] += r['weight'] * (ops[r['operation']](pr(l, i, r['left_point'], m), pr(q, j, r['right_point'], m)) % m != r['observed'])
st = {(i, j): (int(W[0, 1][i, j]), (i, j)) for i in range(8) for j in range(8)}
for b in range(2, 24):
    st = {(j, k): min(((st[i, j][0] + int(W[b - 2, b][i, k] + W[b - 1, b][j, k]), st[i, j][1] + (k,)) for i in range(8))) for j in range(8) for k in range(8)}
best = min(st.values())
mat = []
for b, i in enumerate(best[1]):
    c = list(C[b][i])
    es = [e for e in edges[b] if c in (e[3], e[4])]
    assert len(es) == 1
    e = es[0]
    mat.append([b, e[1], e[2], c, e[4] if e[3] == c else e[3]] + e[5:])
ledger = json.loads(unseal(mat, audit['sealed_polarity_ledger']))
```

### 6. Solve the polarity checksum

The ledger covers 56 records, each with a 192-bit weight derived from its hash. A subset must add up to a given number. Split the weights into two groups of 26 with four bits left to enumerate, match sums modulo 2^64 with sorted arrays, then check each hit against the full sum. The subset says which coefficient pairs to swap, and the swapped list is the key for the last envelope. The arrays of 2^26 sums need several gigabytes of memory in total.

```python
ent = [e for b in range(24) for e in sorted(edges[b])[:3 if b < 8 else 2]]
w = [int.from_bytes(hashlib.sha256(js(e)).digest()[:24], 'big') for e in ent]
T = int(ledger['checksum_decimal'])
M = (1 << 64) - 1

def sums(ws):
    a = np.zeros(1, np.uint64)
    for v in ws:
        a = np.concatenate([a, a + np.uint64(v & M)])
    return a
nl = 26
Ls = sums(w[:nl])
Ls.sort()
R0 = sums(w[nl:nl + 26])
top = w[nl + 26:]

def bits(ws, t):
    h = len(ws) // 2
    A = sums(ws[:h])
    B = np.uint64(t & M) - sums(ws[h:])
    c, i, j = np.intersect1d(A, B, return_indices=True)
    return [[int(x) >> k & 1 for k in range(h)] + [int(y) >> k & 1 for k in range(len(ws) - h)] for x, y in zip(i, j)]
for m in range(1 << len(top)):
    tb = [m >> k & 1 for k in range(len(top))]
    t = T - sum((b * v for b, v in zip(tb, top)))
    X = np.uint64(t & M) - R0
    X.sort()
    pos = np.searchsorted(Ls, X)
    pos[pos == len(Ls)] = 0
    for v in X[Ls[pos] == X]:
        for lb in bits(w[:nl], int(v)):
            for rb in bits(w[nl:nl + 26], t - int(v)):
                b = lb + rb + tb
                if sum((p * q for p, q in zip(b, w))) == T:
                    mat = [e[:3] + ([e[4], e[3]] if q else [e[3], e[4]]) + e[5:] for e, q in zip(ent, b)]
                    print(unseal(mat, ledger['final_envelope']))
                    raise SystemExit
```

## Flag

```
BYPASS_CTF{7h3_r3pl4y_4w4k35_wh47_7h3_w0rld_f0r907}
```
