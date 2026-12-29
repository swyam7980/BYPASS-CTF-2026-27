# Obsidian Lattice

Cryptography | 200 points

## Challenge

The Fireflies concealed the results of a failed expedition in the records of an isolated research facility. Years later, the archive has resurfaced.

Handout: Obsidian_Lattice.json

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `Obsidian_Lattice.json` | Handout: calibration data, two sample streams and an encrypted archive |

## Analysis

The JSON describes an instrument called `FC9` that computes `(a*b + c) mod p` without giving `p`. Two streams of samples have the format `tag, export(sum), export(product)`, and the stated degree is 9.

Each sample is therefore the sum and product of two polynomial values at a hidden point. A sum and a product fix the two values as the roots of a quadratic, but not which root belongs to which polynomial. The coefficients of the four polynomials, packed as 16-bit numbers, contain the key to the archive. False rows are mixed into every table.

## Solution

### 1. Find the modulus

For a true bench row, `a*b + c - r` is a multiple of `p`. The gcd over all 18 rows is 1, because rows 0, 6 and 12 are false. Taking the gcd over triples of rows and keeping the most common value gives `p = 65539`.

### 2. Fit the two maps

For each stream:

- `tag = t0 + t1*x`, fitted on the calibration rows (one bad row)
- `export = a*y + b`, which fits 11 of 13 rows. For each `a`, the first calibration row fixes `b`:

```python
# usage: python export_map.py Obsidian_Lattice.json
import json, sys
d = json.load(open(sys.argv[1]))
p = 65539
for si, s in enumerate(d['streams']):
    cal = s['calibration']
    for a in range(1, p):
        b = (cal[0][3] - a * cal[0][2]) % p
        n = sum((a * r[2] + b) % p == r[3] for r in cal)
        if n >= 3:
            print(si, a, b, n)
```

Results:

| Stream | t0, t1 | a, b |
|---|---|---|
| 0 | 15766, 28084 | 5787, 29412 |
| 1 | 5544, 11323 | 57495, 18135 |

### 3. Separate the polynomials

For each sample, recover `x` from the tag and undo the export map to get the sum `S` and product `P`. Then solve

```text
t^2 - S*t + P = 0  (mod p)
```

The roots are `f(x)` and `g(x)` in unknown order. RANSAC over the root choices finds a degree-9 polynomial that fits. Once `f` is known, `g(x) = S - f(x)`, and `f*g = P` separates real samples from false ones. Seven samples per stream are decoys.

The first script finds one polynomial per stream. Its second argument is the number of RANSAC rounds:

```python
# usage: python poly.py Obsidian_Lattice.json <rounds>
import json, sys, random
from sympy import sqrt_mod
p = 65539

def interp(pts):
    n = len(pts)
    coeffs = [0] * n
    for i, (xi, yi) in enumerate(pts):
        num = [1]
        den = 1
        for j, (xj, _) in enumerate(pts):
            if j == i:
                continue
            num = [((num[k - 1] if k > 0 else 0) - xj * (num[k] if k < len(num) else 0)) % p for k in range(len(num) + 1)]
            den = den * (xi - xj) % p
        f = yi * pow(den, -1, p) % p
        for k in range(n):
            coeffs[k] = (coeffs[k] + f * num[k]) % p
    return coeffs

def ev(c, x):
    r = 0
    for a in reversed(c):
        r = (r * x + a) % p
    return r

d = json.load(open(sys.argv[1]))
p = 65539
TAG = [(15766, 28084), (5544, 11323)]
EXP = [(5787, 29412), (57495, 18135)]
i2 = pow(2, -1, p)
for si, s in enumerate(d['streams']):
    t0, t1 = TAG[si]
    a, b = EXP[si]
    ai = pow(a, -1, p)
    good = [(x, y) for x, t, y, e in s['calibration'] if (t0 + t1 * x) % p == t and (a * y + b) % p == e]
    smp = []
    for t, es, ep in s['samples']:
        x = (t - t0) * pow(t1, -1, p) % p
        S = (es - b) * ai % p
        P = (ep - b) * ai % p
        r = sqrt_mod((S * S - 4 * P) % p, p)
        if r is None:
            smp.append((x, None))
            continue
        smp.append((x, {(S + r) * i2 % p, (S - r) * i2 % p}))
    print(si, 'nonsq', sum((v is None for _, v in smp)), 'dupx', len(set((x for x, _ in smp))))
    cands = [(x, y) for x, y in good] + [(x, y) for x, v in smp if v for y in v]
    best = (0,)
    for it in range(int(sys.argv[2])):
        pts = random.sample(cands, 10)
        if len(set((x for x, _ in pts))) < 10:
            continue
        c = interp(pts)
        sc = sum((1 for x, v in smp if v and ev(c, x) in v)) + sum((ev(c, x) == y for x, y in good))
        if sc > best[0]:
            best = (sc, c)
        if sc > 30:
            break
    print([(x, y, ev(best[1], x) == y) for x, y in good])
    print(si, best)
```

The second takes the two polynomials found (`F`) and derives the partners:

```python
# same imports, interp(), ev(), TAG and EXP as above
F = [[17973, 17985, 16950, 16948, 16689, 16949, 13622, 12357, 17988, 13623], [52659, 7553, 32397, 39644, 9062, 64886, 39832, 53714, 26925, 51489]]
for si, s in enumerate(d['streams']):
    t0, t1 = TAG[si]
    a, b = EXP[si]
    ai = pow(a, -1, p)
    f = F[si]
    oth = []
    bad = []
    for k, (t, es, ep) in enumerate(s['samples']):
        x = (t - t0) * pow(t1, -1, p) % p
        S = (es - b) * ai % p
        P = (ep - b) * ai % p
        fx = ev(f, x)
        g = (S - fx) % p
        if fx * g % p == P:
            oth.append((x, g))
        else:
            bad.append(k)
    print(si, 'bad', bad)
    g = interp(oth[:10])
    print('g', g, sum((ev(g, x) == y for x, y in oth)), len(oth))
```

### 4. Unpack the dispatch

The coefficients as big-endian 16-bit values, in the order `g0 f0 g1 f1`, form `length | data | crc32`. The length is 57 and the CRC matches:

```text
DISPATCH-5A8F7C43DF5FAB6B4A1B5560EFD573BBFCB4A3488276062B
```

### 5. Archive chain

The 55 archive entries are chained:

```python
# usage: python dec.py Obsidian_Lattice.json N prevfile outfile
import json, sys, hashlib, zlib
d = json.load(open(sys.argv[1]))
n = int(sys.argv[2])
prev = open(sys.argv[3], 'rb').read()
ct = bytes.fromhex(d['archive']['entries'][n - 1])
ks = hashlib.shake_256(b'OL' + n.to_bytes(4, 'big') + prev).digest(len(ct))
x = bytes((a ^ b for a, b in zip(ct, ks)))
open(sys.argv[4], 'wb').write(zlib.decompress(x))
```

`prev` is the dispatch for entry 1, and after that the two answers from the previous entry joined by a bare line feed. A CRLF breaks the key.

| # | Puzzles | # | Puzzles |
|---|---|---|---|
| 1 | Differential Stream / Residue Chronicle | 28 | Exponent Ledger / Mosaic of Salt: Damaged Tesserae |
| 2 | State Bus / Network Projection | 29 | Signed Road Register / Unwritten Parities |
| 3 | Split Codeword / Adjacent Powers | 30 | Phase Mesh / Hidden Dendrite |
| 4 | Black Pendulum: Phantom Clock / Stripe Morgue | 31 | Feedback Cell / Feedback Alphabet |
| 5 | Transposed Bitplanes / Reversible Loom | 32 | Circular Bloom: Repeated Islands / Affine Transport |
| 6 | Serpentine Film / Ivory Mosaic: Missing Runs | 33 | Lane Permutation / Nonlinear Parity |
| 7 | Subset Transcript / Overlapping Export | 34 | Sequence Alignment / Numbered Shares |
| 8 | Glass Orchard: False Plates / Matching Vault | 35 | Ghost Instrument: Coupled Sensors / Sheared Codebook |
| 9 | Composite Register / Resonance Kernel | 36 | Rotated Bit Bus / Latent Channel |
| 10 | State Echo / Orphan Recurrence | 37 | Causal Order / Mixed Radix |
| 11 | Column Cipher / Threefold Budget | 38 | Residue Mirror / Two Half-Rounds |
| 12 | Erased Stripes / Parity Cathedral: Twin Choirs | 39 | Reordered Alphabet / Sparse Quadratic Instrument |
| 13 | Calibration Film / Reservoir Relay | 40 | Scarred Inscription / Cipher Cages |
| 14 | Projection Calc / Unglossed Register | 41 | Drifted Public Clocks / Mutual Preference |
| 15 | Interaction Ghost / Frozen Recurrence | 42 | Postfix Scriptorium / Coupled Placement |
| 16 | Archive of Echoes: Broken Directory / Rational Refraction | 43 | Extension Field Bus / Broken Telegraph: Lost Codebook |
| 17 | Interference Spectrum / Binary Lattice | 44 | Serial Operators / Projective Alphabet |
| 18 | Clockwork Oracle: Scrambled Register Bus / Balanced Severance | 45 | Fragmented Seating / Fracture Plane |
| 19 | Congruence Matrix / Packed Oracle | 46 | Quiet Carrier: Overlapping Frames / Fractional Press |
| 20 | Triangular Function / Carry Cipher | 47 | Root Register / Sealed Cargo |
| 21 | Prism Matrix / Composite-Ring Cipher | 48 | State Bus / Locked Circuit: Clockwork Labyrinth |
| 22 | Polyform Foundry / Perspective Survey | 49 | Affine Transport / Drifted Public Clocks |
| 23 | Circular Multiplication / Weighted Syntax | 50 | Sheared Codebook / Orphan Recurrence |
| 24 | Trellis Echo / Locked Circuit: Clockwork Labyrinth | 51 | Matching Vault / Serial Operators |
| 25 | Integer Lifts / Textile Codec | 52 | Sequence Alignment / Residue Mirror |
| 26 | Parity-Coupled Permutation / Twofold Inventory | 53 | Packed Oracle / Extension Field Bus |
| 27 | Sable Grammar: Fractured Dialects / Field of Mirrors | 54 | Mosaic of Salt: Damaged Tesserae / Stripe Morgue |

Two entries in code, each script taking the decrypted entry and an answer file as arguments. The other solvers are not covered here.

Entry 1. Differential Stream undoes a chained XOR per frame and orders the frames by their CRC links. Residue Chronicle fits a linear calibration per channel, then tries every set of faulty channels with the Chinese remainder theorem:

```python
import json, sys, base64, zlib, hashlib, itertools
d = json.load(open(sys.argv[1]))
C = d['cryptograms']
obs = {o['name']: o for o in C[0]['observations']}
card = obs['card.json']['json']
frames = []
for n, o in obs.items():
    if 'base64' not in o:
        continue
    b = base64.b64decode(o['base64'])
    i = 0
    while i + 12 <= len(b):
        seq = int.from_bytes(b[i:i + 2], 'big')
        par = int.from_bytes(b[i + 2:i + 6], 'big')
        L = int.from_bytes(b[i + 6:i + 8], 'big')
        crc = int.from_bytes(b[i + 8:i + 12], 'big')
        body = b[i + 12:i + 12 + L]
        k = (par ^ seq * 41) & 255
        prev = 0
        pt = bytearray()
        for x in body:
            v = x ^ prev ^ k
            pt.append(v)
            prev = v
        ok = len(body) == L and zlib.crc32(pt) == crc
        print(n, seq, hex(par), L, len(b) - i - 12, ok)
        if ok:
            frames.append((seq, par, crc, bytes(pt)))
        i += 12 + L
frames.sort()
out = b''
par = 0
for seq, pr, crc, pt in frames:
    if pr == par:
        out += pt
        par = crc
print(len(out), par == card['terminal_crc'], hashlib.sha256(out).hexdigest() == card['archive_sha256'])
a1 = out[256:304].decode()
print(repr(a1))
obs = {o['name']: o['json'] for o in C[1]['observations']}
cap = obs['captures.json']
cal = {c['channel']: c for c in obs['channel-calibration.json']['channels']}
lin = {}
for ch, c in cal.items():
    p = c['modulus']
    tv = c['test_vectors']
    best = None
    for (x1, y1), (x2, y2) in itertools.combinations(tv, 2):
        if (x1 - x2) % p == 0:
            continue
        g = (y1 - y2) * pow(x1 - x2, -1, p) % p
        b = (y1 - g * x1) % p
        n = sum(((g * x + b) % p == y for x, y in tv))
        if best is None or n > best[0]:
            best = (n, g, b)
    assert best[0] == len(tv) - 2, (ch, best)
    lin[ch] = (p, best[1], best[2])
res = {r['channel']: (lin[r['channel']][0], (r['captured'] - lin[r['channel']][2]) * pow(lin[r['channel']][1], -1, lin[r['channel']][0]) % lin[r['channel']][0]) for r in cap['records']}
chs = sorted(res)
from sympy.ntheory.modular import crt
for bad in itertools.combinations(chs, cap['faults']):
    use = [c for c in chs if c not in bad]
    v, M = crt([res[c][0] for c in use], [res[c][1] for c in use])
    v = int(v)
    if v < 2 ** cap['bit_limit'] and hashlib.sha256(v.to_bytes(19, 'big')).hexdigest() == cap['sha256']:
        a2 = f"{v}|{','.join(bad)}"
        print(a2)
        break
open(sys.argv[2], 'wb').write((a1 + '\n' + a2).encode())
```

Entry 10. State Echo rebuilds a Mealy machine from traces by voting on the next state. Orphan Recurrence solves for a linear recurrence and runs it backwards:

```python
import json, sys, hashlib, collections, zlib
from sympy import Matrix
d = json.load(open(sys.argv[1]))
C = d['cryptograms']
j = C[0]['observations'][0]['json']
rec = C[0]['observations'][1]['json']
syms = j['input_symbols']
out = {}
for t in j['traces']:
    out[t['start'], t['inputs'][0]] = t['outputs'][0]
print(len(out))
sig = {q: tuple((out[q, a] for a in syms)) for q in j['states']}
votes = collections.defaultdict(collections.Counter)
for t in j['traces']:
    if len(t['inputs']) >= 2:
        for q in j['states']:
            if out[q, t['inputs'][1]] == t['outputs'][1]:
                votes[t['start'], t['inputs'][0]][q] += 1
nxt = {k: v.most_common(1)[0][0] for k, v in votes.items()}
print(len(nxt), [(k, v.most_common(2)) for k, v in votes.items() if len(v) > 1 and v.most_common(2)[1][1] * 2 > v.most_common(1)[0][1]])
bad = 0
for t in j['traces']:
    s = t['start']
    for a in t['inputs']:
        s = nxt[s, a]
    bad += s != t['end']
print('end mismatches', bad)
s = rec['initial']
inp = ''
for b in rec['encoded']:
    a = [a for a in syms if out[s, a] == b][0]
    inp += a
    s = nxt[s, a]
print(s == rec['terminal'], zlib.crc32(inp.encode()) == rec['crc32'])
tab = '\n'.join((f'{q},{a},{out[q, a]},{nxt[q, a]}' for q in sorted(j['states']) for a in syms))
a1 = inp + '|' + hashlib.sha256(tab.encode()).hexdigest()
print(a1)
o = C[1]['observations'][0]['json']
p = o['p']

def rec_of(s):
    X = Matrix([s[i:i + 9] for i in range(9)])
    Y = Matrix(s[9:18])
    if X.det() % p == 0:
        return None
    c = (X.inv_mod(p) * Y).applyfunc(lambda v: v % p)
    c = tuple(c)
    ok = all((sum((c[k] * s[i + k] for k in range(9))) % p == s[i + 9] for i in range(len(s) - 9)))
    return c if ok else None

cs = collections.Counter((rec_of(s) for s in o['probes']))
print(cs.most_common(3))
c = cs.most_common(1)[0][0]
t = o['terminal']
print(hashlib.sha256(','.join(map(str, t[:9])).encode()).hexdigest() == o['answer_sha256'])
s = list(t[:9])
inv0 = pow(c[0], -1, p)
seq = list(t)
while len(seq) < 120:
    x = (seq[8] - sum((c[k] * seq[k - 1] for k in range(1, 9)))) * inv0 % p
    seq.insert(0, x)
a2 = ','.join(map(str, seq[:9]))
print(a2, hashlib.sha256(a2.encode()).hexdigest() == o['answer_sha256'])
open(sys.argv[2], 'wb').write((a1 + '\n' + a2).encode())
```

Entry 55 is the flag.

## Flag

`BYPASS_CTF{obsidian_lattice_585116ffe1087faf5185db9c00b2f23a}`

## Verification and dead ends

The dispatch passes its CRC32. Most puzzles carry their own SHA-256 or CRC, and every answer pair was also checked by the next entry inflating correctly.

Three puzzles were ambiguous as worded. The next entry's decryption settled them:

- Reversible Loom (entry 5): the direction of the rotation. Of the two readings, the one that gives 45 is right.
- Signed Road Register (entry 29): the offset is `pos(b) - pos(a)`.
- Fragmented Seating (entry 45): a gap means `|d| >= v`, and "before" is always strict.

Decoys that were rejected:

- the false bench, calibration and sample rows. The calibration `y` values do not lie on the real polynomials at all.
- an alternate plate frame reading "…GETHER"
- a spread-spectrum frame with code 2, which failed its CRC
- the majority model of instrument A. The minority model is the true one, and instrument B confirms it.
- archive blocks built to collide on CRC
