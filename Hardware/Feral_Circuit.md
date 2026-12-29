# Feral Circuit

Category: Hardware | Points: 200

## Challenge

A salvaged electronic recorder captured the final moments of an underground laboratory. Its last activity remains unexplained.

**Flag format:** `BYPASS_CTF{...}`

The handout is `Feral_Circuit.vcd`, a value change dump from a logic recorder.

## Capture format

| Signal | Width | Role |
|---|---|---|
| `CLK` | 1 | sample on the rising edge |
| `MODE` | 2 | selects the phase |
| `REF` | 8 | known byte during calibration |
| `BUS` | 8 | scrambled byte |
| `ARCHIVE` | 256 | encrypted data |

A `$comment CONTROL` block in the header explains the phases:

- Mode 0 is calibration. `REF` is the real byte and `BUS` is the same byte after a fixed bit permutation and XOR. Eleven probe bits are faulty.
- Mode 1 sends the 57-byte first key over the scrambled bus. Its CRC32 is given.
- Mode 2 sends the archive in 256-bit big-endian words, cut to 1,575,824 bytes.

The archive holds 55 records, each zlib-compressed and XORed with a SHAKE256 keystream:

```
keystream = SHAKE256("FC" || sequence as u32be || previous answers)
```

The hardware part is learning the bus wiring, which gives the first key. Every later key is the pair of answers to the record before.

## Solution

### 1. Sample the capture

Track the current value of every signal and keep the rows where `CLK` is 1. The VCD identifiers `A` to `E` are the clock, mode, reference, bus and archive signals.

```python
import zlib, hashlib, struct, itertools, json, random
cur = {}
rows = []
t = None
body = False

def fl():
    if t is not None:
        rows.append((t, cur.get('A'), cur.get('B'), cur.get('C'), cur.get('D'), cur.get('E')))
for l in open('Feral_Circuit.vcd'):
    l = l.strip()
    if not body:
        body = l.startswith('$enddef')
        continue
    if l[0] == '#':
        fl()
        t = int(l[1:])
    elif l[0] == 'b':
        v, k = l[1:].split()
        cur[k] = int(v, 2)
    else:
        cur[l[1:]] = int(l[0])
fl()
r = [x for x in rows if x[1] == 1]
```

### 2. Recover the bus wiring

For each logical bit, count the mismatches against every physical bit, direct and inverted, and keep the four best candidates. Then try the combinations that use eight different physical bits until the decoded mode 1 bytes match the CRC32 from the header. The faulty probe bits rule out a strict comparison of `REF` and `BUS`, which would reject the correct wiring.

```python
P = [x for x in r if x[2] == 0]
opts = []
for l in range(8):
    o = []
    for p in range(8):
        for c in (0, 1):
            o.append((sum((x[3] >> l & 1 != x[4] >> p & 1 ^ c for x in P)), p, c))
    opts.append(sorted(o)[:4])
B = [x[4] for x in r if x[2] == 1]
for ch in itertools.product(*opts):
    if len({c[1] for c in ch}) < 8:
        continue
    d = bytes((sum(((b >> p & 1 ^ c) << l for l, (e, p, c) in enumerate(ch))) for b in B))
    if zlib.crc32(d) == 1085955926:
        print(sum((c[0] for c in ch)), d)
        break
```

### 3. Split and decrypt the archive

Records have u32be length prefixes. A decrypted record starts with `FWR3` and holds two puzzles, each a `SPEC` text followed by `DATA` in JSON.

```python
A = b''.join((x[5].to_bytes(32, 'big') for x in r if x[2] == 2))[:1575824]
recs = []
i = 0
while i < len(A):
    n = int.from_bytes(A[i:i + 4], 'big')
    recs.append(A[i + 4:i + 4 + n])
    i += 4 + n

def dec(seq, prev):
    c = recs[seq - 1]
    k = hashlib.shake_256(b'FC' + struct.pack('>I', seq) + prev).digest(len(c))
    return zlib.decompress(bytes((a ^ b for a, b in zip(c, k))))

def parse(x):
    if x[:4] != b'FWR3':
        return x
    i = 4
    out = []
    while i < len(x):
        t = x[i:i + 4]
        l = int.from_bytes(x[i + 4:i + 8], 'big')
        b = x[i + 8:i + 8 + l]
        i += 8 + l
        if t == b'SPEC':
            out.append([b.decode(), None])
        else:
            out[-1][1] = json.loads(b)
    return out
rec = parse(dec(1, d))
```

A wrong answer pair cannot open the next record because the zlib step fails. Some puzzles also give a SHA-256 of the answer.

### 4. Record 1

Coupled Placement assigns 11 modules to 11 slots at minimum cost, where the cost includes pairwise interaction times distance. Branch and bound solves it. Frozen Recurrence is an order 11 linear recurrence modulo a prime with damaged traces. Solve for the coefficients from random sets of 11 traces until most traces agree, then extend the terminal seed.

```python
J = rec[0][1][0]['json']
D = J['distance']
P = J['placement']
I = J['interaction']

def search(i, used, a, c):
    if c > best[0]:
        return
    if i == 11:
        if c < best[0]:
            best[:] = [c, a[:], 1]
        elif c == best[0]:
            best[2] += 1
        return
    o = []
    for s in range(11):
        if used >> s & 1 or P[i][s] is None:
            continue
        o.append((c + P[i][s] + sum((I[i][k] * D[s][a[k]] for k in range(i))), s))
    for x, s in sorted(o):
        search(i + 1, used | 1 << s, a + [s], x)
best = [10 ** 9, None, 0]
search(0, 0, [], 0)
A = ','.join(map(str, best[1])) + '|' + str(best[0])
R = rec[1][1][0]['json']
p = R['modulus']
T = R['traces']

def solve(M, n):
    M = [r[:] for r in M]
    for c in range(n):
        q = next((r for r in range(c, n) if M[r][c]), None)
        if q is None:
            return None
        M[c], M[q] = (M[q], M[c])
        v = pow(M[c][c], -1, p)
        M[c] = [x * v % p for x in M[c]]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c]
                M[r] = [(x - f * y) % p for x, y in zip(M[r], M[c])]
    return [r[n] for r in M]

def run(c, s, n):
    s = list(s)
    for _ in range(n):
        s.append(sum((x * y for x, y in zip(c, s[::-1]))) % p)
    return s[11:]
random.seed(1)
while 1:
    S = random.sample(T, 11)
    c = solve([t[:11][::-1] + [t[11]] for t in S], 11)
    if not c:
        continue
    m = [sum((x != y for x, y in zip(run(c, t[:11], 7), t[11:]))) for t in T]
    if m.count(1) > 40:
        print(set(m))
        break
B = ','.join(map(str, c)) + '|' + ','.join(map(str, run(c, R['terminal_seed'], 32)))
rec = parse(dec(2, (A + '\n' + B).encode()))
```

### 5. Shared helpers for the modular puzzles

Many records are linear systems over a prime field with a few corrupted rows. A solver that samples `k` rows, solves, and counts disagreements covers most of them:

```python
def cs(x):
    return ','.join(map(str, x))

def rref(M, p, nc=None):
    M = [[x % p for x in r] for r in M]
    nc = nc or len(M[0])
    r = 0
    pv = []
    for c in range(nc):
        q = next((i for i in range(r, len(M)) if M[i][c]), None)
        if q is None:
            continue
        M[r], M[q] = (M[q], M[r])
        v = pow(M[r][c], -1, p)
        M[r] = [x * v % p for x in M[r]]
        for i in range(len(M)):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(x - f * y) % p for x, y in zip(M[i], M[r])]
        pv.append(c)
        r += 1
        if r == len(M):
            break
    return (M, pv)

def solve(M, p):
    """augmented; unique solution or None"""
    n = len(M[0]) - 1
    R, pv = rref(M, p)
    if pv != list(range(n)):
        return None
    return [R[i][n] for i in range(n)]

def ransac(rows, p, k, maxbad):
    """rows augmented"""
    while 1:
        r = solve(random.sample(rows, k), p)
        if r is None:
            continue
        b = [i for i, q in enumerate(rows) if (sum((u * v for u, v in zip(r, q))) - q[-1]) % p]
        if len(b) <= maxbad:
            return (r, b)
```

Record 54's Parity Cathedral is an example. Each row gives an unordered pair of values from two polynomials U and V. Their sum S = U+V is found with `ransac`, their product by a direct solve, and the difference is the polynomial square root of S² - 4UV:

```python
import sympy
J = rec[0][1][0]['json']
p = J['modulus']
d = J['degree_each']
Q = [(r['x'], *r['unordered_pair']) for r in J['rows'] if r.get('unordered_pair')]
S, b = ransac([[pow(x, i, p) for i in range(d + 1)] + [u + v] for x, u, v in Q], p, d + 1, J['bad_pairs'])
bad = sorted((Q[i][0] for i in b))
G = [q for q in Q if q[0] not in bad]
Pr = solve([[pow(x, i, p) for i in range(2 * d + 1)] + [u * v] for x, u, v in G[:2 * d + 1]], p)
D = [-4 * x for x in Pr]
for i in range(d + 1):
    for j in range(d + 1):
        D[i + j] += S[i] * S[j]
D = [x % p for x in D]
R = [0] * (d + 1)
R[d] = sympy.ntheory.sqrt_mod(D[2 * d], p)
iv = pow(2 * R[d], -1, p)
for k in range(d - 1, -1, -1):
    R[k] = (D[d + k] - sum((R[i] * R[d + k - i] for i in range(k + 1, d)))) * iv % p
h = pow(2, -1, p)
U, V = sorted(([(s + r) * h % p for s, r in zip(S, R)], [(s - r) * h % p for s, r in zip(S, R)]))
A = f'{cs(U)}|{cs(V)}|{cs(bad)}'
```

### 6. The rest of the chain

| Record | First puzzle | Second puzzle |
|---|---|---|
| 1 | Coupled Placement | Frozen Recurrence |
| 2 | Packed Oracle | Halfword Machine |
| 3 | Predicate Machine | Quadrature Watermark |
| 4 | Interference Spectrum | Factory Interlock |
| 5 | Fragmented Seating | Eight-Lane Stegogram |
| 6 | Postfix Scriptorium | Rational Refraction |
| 7 | Split Codeword | Projective Alphabet |
| 8 | Fractional Press | Threefold Budget |
| 9 | Mosaic of Salt: Damaged Tesserae | Last Logbook: Anonymous Media |
| 10 | Textile Codec | Physical Instruction Bus |
| 11 | State Echo | Masked Parity Volume |
| 12 | Sheared Codebook | Serial Operators |
| 13 | State Bus | Reversible Loom |
| 14 | Noncommuting Operations | Spectrum Card |
| 15 | Column Cipher | Balanced Severance |
| 16 | Interaction Ghost | Unwritten Parities |
| 17 | Network Projection | Matching Vault |
| 18 | Unglossed Register | Prism Matrix |
| 19 | Feedback Alphabet | Sable Grammar: Fractured Dialects |
| 20 | Causal Order | Phase Mesh |
| 21 | Red Dispatch: Shared Rig | Parity-Coupled Permutation |
| 22 | Clockwork Oracle: Scrambled Register Bus | Field of Mirrors |
| 23 | Sequence Alignment | Quiet Carrier: Overlapping Frames |
| 24 | Mixed Radix | Feedback Cell |
| 25 | Composite Register | Congruence Matrix |
| 26 | Drift Register | Weighted Syntax |
| 27 | Carry Cipher | Phantom Choir: Detuned Pilot |
| 28 | Extension Field Bus | Numbered Shares |
| 29 | Overlapping Export | Locked Circuit: Clockwork Labyrinth |
| 30 | Trajectory Forge | Two Half-Rounds |
| 31 | Stripe Morgue | Subset Transcript |
| 32 | Glass Orchard: False Plates | Residue Chronicle |
| 33 | Reservoir Relay | Relative Datum |
| 34 | Polyform Foundry | Copper Ledger: Split Settlement |
| 35 | Adjacent Powers | Broken Telegraph: Lost Codebook |
| 36 | Root Register | Serpentine Film |
| 37 | Binary Lattice | Black Pendulum: Phantom Clock |
| 38 | Integer Lifts | Exponent Ledger |
| 39 | Trellis Echo | Ivory Mosaic: Missing Runs |
| 40 | Cipher Cages | Twofold Inventory |
| 41 | Scarred Inscription | Rotated Bit Bus |
| 42 | Triangular Function | Nonlinear Parity |
| 43 | Parity Cathedral: Twin Choirs | Blackout Timetable |
| 44 | Latent Channel | Hidden Dendrite |
| 45 | Resonance Kernel | Projection Calc |
| 46 | Single-Pass Itinerary | Archive of Echoes: Broken Directory |
| 47 | Circular Multiplication | Ghost Instrument: Coupled Sensors |
| 48 | Single-Pass Itinerary | Congruence Matrix |
| 49 | Integer Lifts | Interaction Ghost |
| 50 | Halfword Machine | Phase Mesh |
| 51 | Interference Spectrum | Glass Orchard: False Plates |
| 52 | Factory Interlock | Triangular Function |
| 53 | Threefold Budget | Archive of Echoes: Broken Directory |
| 54 | Parity Cathedral: Twin Choirs | Causal Order |

With the answers to record 54, the last record decrypts to plain text instead of an `FWR3` record, and that text is the flag.

## Flag

```
BYPASS_CTF{feral_circuit_73fbfc602356d5cc79253748c5511ec1}
```
