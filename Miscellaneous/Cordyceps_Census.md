# Cordyceps Census

Category: Miscellaneous | Points: 200

## Challenge

A handwritten quarantine register was transcribed shortly before its keeper disappeared. The final entries point to an account that was deliberately buried.

**Flag format:** `BYPASS_CTF{...}`

The handout is `Cordyceps_Census.csv`, with the columns `type,index,value`.

## Container format

The register is a container with four row types:

| Type | Rows | Content |
|---|---|---|
| `control` | 1 | JSON that documents the whole format |
| `grid` | 9 | a sudoku, with 0 for blanks |
| `glyph` | 57 | `[row, column, nine symbols]` |
| `archive` | 185 | base64 fragments indexed `sequence:part:total` |

The archive fragments join into 55 encrypted records. According to the control row, each one is zlib data XORed with a SHAKE256 keystream:

```
keystream = SHAKE256("CC" || sequence as u32be || previous answers)
```

For record 1, "previous answers" is the text recovered from the sudoku. After that it is the two answers of the preceding record joined by a line feed. Records 1 to 54 hold two puzzles each and record 55 is the flag, so the records have to be solved in order.

## Solution

### 1. Parse the file and get the first key

Solve the sudoku (it has one solution). Each glyph gives a cell and nine symbols; the digit in that cell selects the symbol, with digit 1 as the first. The 57 symbols in order are the first key.

```python
import csv, json, base64, hashlib, zlib, struct, io, itertools
csv.field_size_limit(10 ** 9)
R = list(csv.reader(open('Cordyceps_Census.csv', encoding='utf8')))
A = {}
for t, i, v in R:
    if t == 'archive':
        s, p, n = map(int, i.split(':'))
        A.setdefault(s, {})[p] = v
C = {s: base64.b64decode(''.join((d[p] for p in sorted(d)))) for s, d in A.items()}

def dec(seq, prev):
    c = C[seq]
    k = hashlib.shake_256(b'CC' + struct.pack('>I', seq) + prev.encode()).digest(len(c))
    return zlib.decompress((int.from_bytes(c, 'big') ^ int.from_bytes(k, 'big')).to_bytes(len(c), 'big'))

def dispatch():
    g = [[int(c) for c in v] for t, _, v in R if t == 'grid']

    def ok(r, c, d):
        return all((g[r][k] != d and g[k][c] != d for k in range(9))) and all((g[r // 3 * 3 + a][c // 3 * 3 + b] != d for a in range(3) for b in range(3)))
    sols = []

    def s():
        for r in range(9):
            for c in range(9):
                if not g[r][c]:
                    for d in range(1, 10):
                        if ok(r, c, d):
                            g[r][c] = d
                            s()
                            g[r][c] = 0
                    return
        sols.append([x[:] for x in g])
    s()
    assert len(sols) == 1
    return ''.join((json.loads(v)[2][sols[0][json.loads(v)[0]][json.loads(v)[1]] - 1] for t, _, v in R if t == 'glyph'))
```

### 2. Walk the chain

Each decrypted record is another CSV with a puzzle name, a specification that states the exact answer format, and the observations as JSON or base64 files. A wrong answer produces a wrong keystream and zlib rejects it, which makes every step self-checking.

```python
def recs(raw):
    return [(r['record'], r['specification'], {o['name']: o['json'] if 'json' in o else base64.b64decode(o['base64']) if 'base64' in o else o for o in json.loads(r['observations'])}) for r in csv.DictReader(io.StringIO(raw.decode()))]

def sha(s):
    return hashlib.sha256(s.encode() if isinstance(s, str) else s).hexdigest()

def finish(n, answers):
    return dec(n + 1, '\n'.join(answers))
stage = dec(1, dispatch())
```

`solve_mod` is the helper used by most of the linear algebra puzzles:

```python
def solve_mod(A, b, p):
    """returns (x, free) or None"""
    n = len(A[0])
    M = [[v % p for v in r] + [c % p] for r, c in zip(A, b)]
    piv = []
    r = 0
    for c in range(n):
        k = next((i for i in range(r, len(M)) if M[i][c]), None)
        if k is None:
            continue
        M[r], M[k] = (M[k], M[r])
        iv = pow(M[r][c], -1, p)
        M[r] = [v * iv % p for v in M[r]]
        for i in range(len(M)):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(a - f * d) % p for a, d in zip(M[i], M[r])]
        piv.append(c)
        r += 1
    if any((m[n] for m in M[r:])):
        return None
    x = [0] * n
    for i, c in enumerate(piv):
        x[c] = M[i][n]
    return (x, [c for c in range(n) if c not in piv])
```

### 3. Record 1: Glass Orchard and Overlapping Export

Glass Orchard gives four pairs of BMP plates. XOR each exposed plate with its reference, find the fiducial triads that form a square lattice, and read the low bits off the lattice. Decoy triads have the same colours and geometry, so only plates whose CRC32 matches are kept. A combined CRC32 then picks the right set of three.

Overlapping Export is a set of rotated, overlapping fragments of a 101-element ring. Undo each rotation and write the values back to their positions.

```python
import numpy as np
r = recs(stage)
o = r[0][2]
card = o['plate-card.json']

def im(b):
    off = struct.unpack('<I', b[10:14])[0]
    return np.frombuffer(b[off:off + 128 * 128 * 3], np.uint8).reshape(128, 128, 3).astype(int)
H = set()
for p in range(4):
    e, f = (im(o[f'plate-{p}-exposed.bmp']), im(o[f'plate-{p}-reference.bmp']))
    P = [[(x, y) for y, x in np.argwhere((f == c).all(2))] for c in card['fiducial_bgr']]
    X = e ^ f
    for a, b, c in itertools.product(*P):
        u = (b[0] - a[0], b[1] - a[1])
        v = (c[0] - a[0], c[1] - a[1])
        if u[0] * v[0] + u[1] * v[1] or u[0] ** 2 + u[1] ** 2 != v[0] ** 2 + v[1] ** 2 or (u[0] and u[1]):
            continue
        for k in range(3):
            try:
                bits = []
                for y in range(1, 16):
                    for x in range(1, 16):
                        px = a[0] + x * u[0] + y * v[0]
                        py = a[1] + x * u[1] + y * v[1]
                        if not (0 <= px < 128 and 0 <= py < 128):
                            raise IndexError
                        bits.append(X[py, px, (x + 2 * y + k) % 3] & 1)
            except IndexError:
                break
            B = np.packbits(np.array(bits[:208], np.uint8)).tobytes()
            if zlib.crc32(B[:22]) == int.from_bytes(B[22:], 'big'):
                H.add((B[0], B[2:22]))
                print(p, B)
A0 = None
for t in itertools.product(*[[m for i, m in H if i == q] for q in range(3)]):
    if zlib.crc32(b''.join(t)) == card['combined_crc32']:
        A0 = b''.join(t).decode()
print(A0)
j = r[1][2]['observations.json']
s = [None] * 101
bad = 0
for st, rot, fr in j['records']:
    og = fr[-rot:] + fr[:-rot] if rot else fr
    for i, v in enumerate(og):
        q = (st + i) % 101
        if s[q] not in (None, v):
            bad += 1
        s[q] = v
A1 = ','.join((str(s[i]) for i in j['indices']))
print(bad, A1, sha(A1) == j['answer_sha256'])
stage = finish(1, [A0, A1])
```

### 4. Record 2: Ivory Mosaic

A 24x24 nonogram with some run lengths missing, plus totals for each line, quadrant and diagonal. Z3 handles it with one-hot start and end variables per run:

```python
from z3 import *
r = recs(stage)
d = r[1][2]['damaged-clues.json']
n = 24
X = [[Bool(f'x{i}_{j}') for j in range(n)] for i in range(n)]
S = Solver()

def line(cells, cl, nm):
    runs, tot = (cl['runs'], cl['total'])
    L = len(runs)
    st = [[Bool(f'{nm}s{t}_{i}') for i in range(n)] for t in range(L)]
    en = [[Bool(f'{nm}e{t}_{i}') for i in range(n + 1)] for t in range(L)]
    for t in range(L):
        S.add(PbEq([(b, 1) for b in st[t]], 1), PbEq([(b, 1) for b in en[t]], 1))
        for i in range(n):
            if runs[t] is not None:
                if i + runs[t] <= n:
                    S.add(Implies(st[t][i], en[t][i + runs[t]]))
                else:
                    S.add(Not(st[t][i]))
            for e in range(i + 1):
                S.add(Or(Not(st[t][i]), Not(en[t][e])))
        if t:
            for i in range(n + 1):
                for j in range(min(i + 1, n)):
                    S.add(Or(Not(en[t - 1][i]), Not(st[t][j])))
    # cell filled iff in some run: started<=i and end>i
    for i in range(n):
        S.add(cells[i] == Or([And(Or(st[t][:i + 1]), Or(en[t][i + 1:])) for t in range(L)]))
    S.add(PbEq([(c, 1) for c in cells], tot))
for i in range(n):
    line(X[i], d['rows'][i], f'r{i}')
    line([X[j][i] for j in range(n)], d['columns'][i], f'c{i}')
h = 12
for q, (a, b) in enumerate([(0, 0), (0, h), (h, 0), (h, h)]):
    S.add(PbEq([(X[a + i][b + j], 1) for i in range(h) for j in range(h)], d['quadrants'][q]))
S.add(PbEq([(X[i][i], 1) for i in range(n)], d['diagonals'][0]), PbEq([(X[i][n - 1 - i], 1) for i in range(n)], d['diagonals'][1]))
print(S.check())
M = S.model()
A1 = ''.join(('1' if is_true(M[X[i][j]]) else '0' for i in range(n) for j in range(n)))
```

The other half of record 2, Feedback Alphabet, is a cipher of the form `c[i] = m[i] + k[i mod p] + a*c[i-1] (mod 251)`. Known probes give `p`, `a` and the key by majority vote:

```python
from collections import Counter
o = r[0][2]['observations.json']
best = []
for p in range(5, 11):
    for a in range(251):
        k = []
        sc = 0
        for q in range(p):
            C1 = Counter(((c[i] - m[i] - a * c[i - 1]) % 251 for m, c in o['probes'] for i in range(q or p, len(m), p)))
            v, n = C1.most_common(1)[0]
            k.append(v)
            sc += n
        best.append((sc, p, a, k))
best.sort(reverse=True)
t = o['target']
A0 = None
for sc, p, a, k in best[:5]:
    ivs = Counter(((c[0] - m[0] - k[0]) * pow(a, -1, 251) % 251 for m, c in o['probes'])) if a else {0: 1}
    for iv in ivs:
        pr = iv
        s = ''
        for i, c in enumerate(t):
            s += chr((c - k[i % p] - a * pr) % 251)
            pr = c
        if sha(s) == o['answer_sha256']:
            A0 = s
            print(s)
stage = finish(2, [A0, A1])
```

### 5. Record 54: Twofold Inventory and Drift Register

Twofold Inventory asks for a subset of items that matches a total mass, a total flux and the count per class. All the constraints are hashed into one 64-bit sum, which turns the problem into a plain meet-in-the-middle subset sum. Drift Register fits `raw = g*t + b + t//p` per device by majority vote, then orders the events by true time.

```python
import random
r = recs(stage)
o = r[0][2]['inventory.json']
it = o['items']
random.seed(1)
M = (1 << 64) - 1
w = [random.getrandbits(64) | 1 for _ in range(7)]
h = lambda m, f, c: m * w[0] + f * w[1] + sum((a * b for a, b in zip(c, w[2:]))) & M
base = min((i['class'] for i in it))
val = [h(i['mass'], i['flux'], [int(k == i['class'] - base) for k in range(5)]) for i in it]

def sums(v):
    a = np.zeros(1, np.uint64)
    for x in v:
        a = np.concatenate([a, a + np.uint64(x)])
    return a
n = len(it) // 2
a, b = (sums(val[:n]), sums(val[n:]))
T = np.uint64(h(o['total_mass'], o['total_flux'], o['class_counts']))
_, ia, ib = np.intersect1d(a, T - b, return_indices=True)
print(len(ia))
sel = [it[i] for i in range(len(it)) if (int(ia[0]) >> i & 1 if i < n else int(ib[0]) >> i - n & 1)]
assert sum((i['mass'] for i in sel)) == o['total_mass'] and sum((i['flux'] for i in sel)) == o['total_flux']
A0 = ','.join(sorted((i['id'] for i in sel)))
print(A0)
from collections import Counter
o = r[1][2]['clock-register.json']
P = {}
for d in sorted({c['device'] for c in o['calibration']}):
    T = [(c['reference'], c['raw']) for c in o['calibration'] if c['device'] == d]
    B = []
    for g in o['gain_options']:
        for p in range(o['step_period_bounds'][0], o['step_period_bounds'][1] + 1):
            b, n = Counter((y - g * t - t // p for t, y in T)).most_common(1)[0]
            B.append((n, g, b, p))
    B.sort(reverse=True)
    print(d, len(T), B[:2])
    P[d] = B[0][1:]
ev = []
for e in o['events']:
    g, b, p = P[e['device']]
    t0 = int((e['raw'] - b) / (g + 1 / p))
    c = [t for t in range(t0 - 5, t0 + 6) if g * t + b + t // p == e['raw']]
    assert len(c) == 1
    ev.append((c[0], e['id']))
ev.sort()
A1 = ','.join((i for _, i in ev)) + '|' + ';'.join((f'{d}:' + ','.join(map(str, P[d])) for d in sorted(P)))
print(finish(54, [A0, A1]))
```

Record 55 contains only the flag.

### 6. The rest of the chain

The other solvers follow the same pattern: load the record, solve both puzzles in the format the specification asks for, and call `finish`. Many observation sets contain deliberate errors, so use majority votes or random sampling instead of trusting single samples. Some records include a SHA-256 or CRC32 of the answer that can be checked before moving on.

| Record | First puzzle | Second puzzle |
|---|---|---|
| 1 | Glass Orchard: False Plates | Overlapping Export |
| 2 | Feedback Alphabet | Ivory Mosaic: Missing Runs |
| 3 | Blackout Timetable | Trajectory Forge |
| 4 | Unglossed Register | Root Register |
| 5 | Twofold Inventory | Quiet Carrier: Overlapping Frames |
| 6 | Reservoir Relay | Circular Multiplication |
| 7 | Shifted Scanlines | Erased Stripes |
| 8 | Adjacent Powers | Sequence Alignment |
| 9 | Stripe Morgue | Fracture Plane |
| 10 | Causal Order | Cold Constellation: Twin Plates |
| 11 | Column Cipher | Anonymous Scans |
| 12 | Drifted Public Clocks | Locked Circuit: Clockwork Labyrinth |
| 13 | Last Logbook: Anonymous Media | Latent Channel |
| 14 | Congruence Matrix | Resonance Kernel |
| 15 | Prism Matrix | Feedback Cell |
| 16 | Line of Sight | Factory Interlock |
| 17 | Weighted Syntax | Mutual Preference |
| 18 | Anonymous Landmarks | Unwritten Parities |
| 19 | Fractional Press | Circular Bloom: Repeated Islands |
| 20 | Exponent Ledger | Subset Transcript |
| 21 | Alias Notebooks | Differential Stream |
| 22 | Residue Mirror | Polyform Foundry |
| 23 | Projection Calc | Single-Pass Itinerary |
| 24 | Mixed Radix | Walking Survey |
| 25 | Trellis Echo | Black Pendulum: Phantom Clock |
| 26 | Relative Datum | Phase Mesh |
| 27 | Matching Vault | Scarred Inscription |
| 28 | Phantom Choir: Detuned Pilot | Rotated Bit Bus |
| 29 | Composite Register | Residue Chronicle |
| 30 | Meridian Ash: Broken Datum | Serial Operators |
| 31 | Fragmented Seating | Archive of Echoes: Broken Directory |
| 32 | Split Codeword | Coupled Placement |
| 33 | Threefold Budget | Violet Transit: Curfew Network |
| 34 | Spectrum Card | Drift Register |
| 35 | Lane Permutation | Cipher Cages |
| 36 | Mosaic of Salt: Damaged Tesserae | Sable Grammar: Fractured Dialects |
| 37 | Interference Spectrum | Numbered Shares |
| 38 | Signed Road Register | Two Half-Rounds |
| 39 | Hidden Dendrite | Carry Cipher |
| 40 | Projective Alphabet | Red Dispatch: Shared Rig |
| 41 | Balanced Severance | Triangular Function |
| 42 | Directory Rollback | State Bus |
| 43 | Copper Ledger: Split Settlement | Reordered Alphabet |
| 44 | Ghost Instrument: Coupled Sensors | State Echo |
| 45 | Interaction Ghost | Sealed Cargo |
| 46 | Serpentine Film | Network Projection |
| 47 | Anisotropic Survey | Perspective Survey |
| 48 | Spectrum Card | Phase Mesh |
| 49 | Factory Interlock | Mixed Radix |
| 50 | Latent Channel | Prism Matrix |
| 51 | Directory Rollback | Erased Stripes |
| 52 | Composite Register | Cold Constellation: Twin Plates |
| 53 | Fragmented Seating | Carry Cipher |
| 54 | Twofold Inventory | Drift Register |

Several names return late in the chain with new data, so the earlier solvers can be reused.

## Flag

```
BYPASS_CTF{cordyceps_census_d2cb6be32e9057854b43abc5ade69799}
```
