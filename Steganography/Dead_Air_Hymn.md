# Dead Air Hymn

Category: Steganography | Points: 200

## Challenge

A damaged radio in an abandoned safehouse plays a final transmission from the night the evacuation failed.

**Flag format:** `BYPASS_CTF{...}`

The handout is `Dead_Air_Hymn.wav`, 8 kHz stereo 16-bit audio with extra RIFF chunks.

## File structure

Three chunks are ignored by audio players:

| Chunk | Size | Content |
|---|---|---|
| `nrly` | 256 | JSON that describes the modem used in the audio |
| `nIDX` | 497 | JSON that describes the archive and its encryption |
| `nARC` | 4,704,852 | the archive, disguised as 16-bit samples |

`nrly` says the sound is DTMF. There is a 16-symbol pilot for the digits `0` to `F`, symbols alternate between 480 and 600 samples, and packets carry Hamming(7,4) error correction and a CRC32.

`nIDX` says the archive holds 55 records, each zlib-compressed and XORed with a SHAKE256 keystream:

```
keystream = SHAKE256("DH" || sequence as u32be || previous answers)
```

The key for record 1 is the message sent over the modem. Later keys are the two answers of the previous record, joined by a line feed.

## Solution

### 1. Extract the archive

Read `nARC` as little-endian u16 samples, keep the low nibble of each and pack two nibbles into a byte, high nibble first. The result is a list of records with u32le length prefixes.

```python
import sys, struct, hashlib, zlib, json, itertools
import numpy as np
d = open('Dead_Air_Hymn.wav', 'rb').read()
print(d[44:300])
print(d[1685712:1685712 + 497])
a = np.frombuffer(d[1686218:1686218 + 4704852], '<u2')
n = (a & 15).astype(np.uint8)
b = (n[0::2] << 4 | n[1::2]).tobytes()
p = 0
RECS = []
while p < len(b):
    n = struct.unpack('<I', b[p:p + 4])[0]
    RECS.append(b[p + 4:p + 4 + n])
    p += 4 + n
```

### 2. Decode the audio

The modem signal is in half the difference of the two channels. The decoder does the following:

1. Tries clock factors from 0.94 to 1.06 and keeps the one with the strongest pilot.
2. Builds the DTMF symbol to hex digit map from the pilot.
3. Decodes the eight packet segments, testing symbol counts and the 480/600 timing order.
4. Undoes the column interleaving, corrects single-bit errors with Hamming(7,4) and checks each packet's CRC32.
5. Joins the packet data by index and inflates it.

`segs` holds the start offset and length, in samples, of each packet in the audio.

```python
s = np.frombuffer(d[308:308 + 1685396], '<i2').reshape(-1, 2).astype(float)
x = (s[:, 0] - s[:, 1]) / 2
R = [697, 770, 852, 941]
C = [1209, 1336, 1477, 1633]
K = '123A456B789C*0#D'
t = np.arange(len(x)) / 8000
cs = None

def setk(k):
    global cs
    cs = [np.concatenate([[0], np.cumsum(x * np.exp(-2j * np.pi * f * k * t))]) for f in R + C]

def sym(a, b):
    m = (b - a) * 0.12
    a, b = (int(a + m), int(b - m))
    P = [abs(c[b] - c[a]) / (b - a) for c in cs]
    r = int(np.argmax(P[:4]))
    c = int(np.argmax(P[4:]))
    return (K[r * 4 + c], P[r] + P[4 + c])

def dec(a, e, durs):
    b = a + np.concatenate([[0], np.cumsum(durs)]) * (e - a) / sum(durs)
    q = [sym(b[i], b[i + 1]) for i in range(len(durs))]
    return (''.join((z[0] for z in q)), np.mean([z[1] for z in q]))
bs = None
for k in np.arange(0.94, 1.06, 0.0025):
    setk(k)
    q = dec(207, 10108, [600] * 16)
    if bs is None or q[1] > bs[1]:
        bs = (*q, k)
setk(bs[2])
pil = bs[0]
mp = {c: i for i, c in enumerate(pil)}
segs = [(10427, 53691), (64452, 32158), (96986, 53691), (150987, 53686), (205095, 53810), (259200, 53809), (313276, 53811), (367271, 53691)]

def ham(nb, m):
    # rows = codewords
    bits = [v >> 3 - j & 1 for v in nb for j in range(4)][:m * 7]
    cw = [[bits[c * m + r] for c in range(7)] for r in range(m)]
    o = []
    err = 0
    for w in cw:
        sy = 0
        for i, b in enumerate(w):
            if b:
                sy ^= i + 1
        if sy:
            w[sy - 1] ^= 1
            err += 1
        o.append(w[2] << 3 | w[4] << 2 | w[5] << 1 | w[6])
    return (bytes((o[i] << 4 | o[i + 1] for i in range(0, len(o), 2))), err)
pk = {}
for a, n in segs:
    best = None
    for N in range(30, 125):
        for p in ((480, 600), (600, 480), (480, 480)):
            q = dec(a, a + n, [p[i % 2] for i in range(N)])
            if best is None or q[1] > best[1]:
                best = (*q, N, p)
    v = [mp[c] for c in best[0]]
    L = v[6] * 256 + v[7] * 16 + v[8]
    m = 2 * L
    for LL in {L, v[6] * 100 + v[7] * 10 + v[8]}:
        by, err = ham(v[9:] + [0] * 400, 2 * LL)
        ok = len(by) > 4 and zlib.crc32(by[:-4]) == struct.unpack('>I', by[-4:])[0]
        if ok:
            pk[by[2]] = by
st = b''.join((pk[i][9:9 + pk[i][8]] for i in sorted(pk)))
dispatch = zlib.decompress(st).decode()
print(dispatch)
```

The message is the first key:

```
DISPATCH-E02E116A84FBD5D1175F53FBC32DDDEB1A55AD55EF66B762
```

### 3. Open the records

A decrypted record starts with `NRC4` and holds two JSON objects, each with a name, a specification and the observations. If an answer is wrong, zlib rejects the next record.

```python
def unseal(i, prev):
    c = RECS[i - 1]
    k = hashlib.shake_256(b'DH' + struct.pack('>I', i) + prev.encode()).digest(len(c))
    return zlib.decompress((np.frombuffer(c, np.uint8) ^ np.frombuffer(k, np.uint8)).tobytes())

def parse(o):
    if o[:4] != b'NRC4':
        return o[:100]
    p = 4
    r = []
    while p < len(o):
        n = struct.unpack('<I', o[p:p + 4])[0]
        r.append(json.loads(o[p + 4:p + 4 + n]))
        p += 4 + n
    return r

def save(i, answers):
    # try to open record i+1 with the answers to record i
    try:
        o = unseal(i + 1, '\n'.join(answers))
    except zlib.error as e:
        print('REJECT', i, answers, e)
        return None
    return parse(o)
rec = parse(unseal(1, dispatch))
```

### 4. Record 1

Polyform Foundry is an exact cover of a 9x9 plate with holes. Every piece has an anchor cell it must cover. Backtracking on the piece with the fewest remaining placements is fast enough.

```python
A, B = rec
j = A['observations'][0]['json']
W, H = (j['width'], j['height'])
holes = {tuple(h) for h in j['holes']}
free = [(x, y) for y in range(H) for x in range(W) if (x, y) not in holes]

def orient(c):
    o = set()
    c = [tuple(q) for q in c]
    for f in (0, 1):
        for r in range(4):
            c = [(-y, x) for x, y in c]
            mx = min((x for x, y in c))
            my = min((y for x, y in c))
            o.add(tuple(sorted(((x - mx, y - my) for x, y in c))))
        c = [(-x, y) for x, y in c]
    return o
pl = {}
anch = {tuple(v): k for k, v in j['anchors'].items()}
for k, c in j['pieces'].items():
    a = tuple(j['anchors'][k])
    s = set()
    for o in orient(c):
        for ox, oy in o:
            q = frozenset(((x + a[0] - ox, y + a[1] - oy) for x, y in o))
            if all((0 <= x < W and 0 <= y < H and ((x, y) not in holes) and (anch.get((x, y), k) == k) for x, y in q)):
                s.add(q)
    pl[k] = s
sols = []

def go(left, used):
    if len(sols) > 3:
        return
    if not left:
        if len(used and frozenset().union(*used.values())) == len(free):
            sols.append(dict(used))
        return
    occ = frozenset().union(*used.values()) if used else frozenset()
    c = {k: [q for q in pl[k] if not q & occ] for k in left}
    cov = occ.union(*[q for k in left for q in c[k]]) if left else occ
    if len(cov) < len(free):
        return
    k = min(left, key=lambda k: len(c[k]))
    for q in c[k]:
        used[k] = q
        go(left - {k}, used)
        del used[k]
go(frozenset(pl), {})
print('sols', len(sols))
a1 = '|'.join((k + ':' + ','.join((f'{x}.{y}' for x, y in sorted(sols[0][k], key=lambda t: (t[1], t[0])))) for k in sorted(pl)))
```

Interaction Ghost is a linear model with one hidden product term and some corrupted rows. For every pair of features, fit random subsets of eight rows and keep the integer coefficients that match the most rows. The rows that disagree are the corrupted ones.

```python
j = B['observations'][0]['json']
rows = j['rows']
n = len(rows)
X = np.array([r['features'] for r in rows])
y = np.array([r['output'] for r in rows])
rng = np.random.default_rng(1)
best = (0,)
for p in itertools.combinations(range(6), 2):
    M = np.c_[np.ones(n), X, X[:, p[0]] * X[:, p[1]]]
    idx = np.argsort(rng.random((3000, n)), 1)[:, :8]
    A_ = M[idx]
    ok = abs(np.linalg.det(A_)) > 0.001
    c = np.rint(np.linalg.solve(A_[ok], y[idx[ok]][..., None])[..., 0])
    s = (abs(c @ M.T - y) < 0.5).sum(1)
    i = s.argmax()
    if s[i] > best[0]:
        best = (s[i], p, c[i].astype(int), M)
print(best[:3])
bad = [rows[i]['id'] for i in range(n) if round(best[3][i] @ best[2]) != y[i]]
rec = save(1, [a1, '%d,%d|%s|%s' % (*best[1], ','.join(map(str, best[2])), ','.join(sorted(bad)))])
```

### 5. The rest of the chain

Records 2 to 54 work the same way with other puzzle types. From record 48 on, the types repeat with new data, so matching puzzles by name to the earlier solvers finishes the chain.

| Record | First puzzle | Second puzzle |
|---|---|---|
| 1 | Polyform Foundry | Interaction Ghost |
| 2 | Numbered Shares | Rational Refraction |
| 3 | Serial Operators | Mosaic of Salt: Damaged Tesserae |
| 4 | Cipher Cages | Broken Telegraph: Lost Codebook |
| 5 | Serpentine Film | Column Cipher |
| 6 | Field of Mirrors | Lane Permutation |
| 7 | Coupled Placement | State Echo |
| 8 | Exponent Ledger | Interference Spectrum |
| 9 | Fractional Press | Matching Vault |
| 10 | Resonance Kernel | Ivory Mosaic: Missing Runs |
| 11 | Unwritten Parities | Mixed Radix |
| 12 | Integer Lifts | Root Register |
| 13 | Sequence Alignment | Masked Parity Volume |
| 14 | Split Codeword | Shifted Scanlines |
| 15 | Triangular Function | Phantom Choir: Detuned Pilot |
| 16 | Perspective Survey | Weighted Syntax |
| 17 | Projection Calc | Carry Cipher |
| 18 | Threefold Budget | Feedback Alphabet |
| 19 | Relative Datum | Spectrum Card |
| 20 | Eight-Lane Stegogram | Signed Road Register |
| 21 | Erased Stripes | Adjacent Powers |
| 22 | Two Half-Rounds | Projective Alphabet |
| 23 | Phase Mesh | Nonlinear Parity |
| 24 | Three-Plane Watermark | Textile Codec |
| 25 | Drifted Public Clocks | Rotated Bit Bus |
| 26 | Causal Order | Fragmented Seating |
| 27 | Black Pendulum: Phantom Clock | Sealed Cargo |
| 28 | Packed Oracle | Twofold Inventory |
| 29 | Quadrature Watermark | Archive of Echoes: Broken Directory |
| 30 | Frozen Recurrence | Cold Constellation: Twin Plates |
| 31 | Reversible Loom | Quiet Carrier: Overlapping Frames |
| 32 | Residue Chronicle | Balanced Severance |
| 33 | Clockwork Oracle: Scrambled Register Bus | Composite Register |
| 34 | Feedback Cell | Residue Mirror |
| 35 | Chirp Alphabet | Latent Channel |
| 36 | Reordered Alphabet | Subset Transcript |
| 37 | Prism Matrix | Sable Grammar: Fractured Dialects |
| 38 | Hidden Dendrite | Parity Cathedral: Twin Choirs |
| 39 | Circular Multiplication | Trellis Echo |
| 40 | Overlapping Export | Binary Lattice |
| 41 | Glass Orchard: False Plates | Unglossed Register |
| 42 | Circular Bloom: Repeated Islands | Scarred Inscription |
| 43 | Differential Phase | Drift Register |
| 44 | State Bus | Congruence Matrix |
| 45 | Network Projection | Sheared Codebook |
| 46 | Ghost Instrument: Coupled Sensors | Stripe Morgue |
| 47 | Anonymous Scans | Postfix Scriptorium |
| 48 | Drift Register | Cipher Cages |
| 49 | Eight-Lane Stegogram | Masked Parity Volume |
| 50 | State Echo | Frozen Recurrence |
| 51 | Stripe Morgue | Congruence Matrix |
| 52 | Residue Mirror | Unwritten Parities |
| 53 | Packed Oracle | Reversible Loom |
| 54 | Perspective Survey | Sequence Alignment |

Record 55 is not in `NRC4` format. It contains only the flag.

## Flag

```
BYPASS_CTF{dead_air_hymn_1d946854842a069aa56e4dec90da72fb}
```
