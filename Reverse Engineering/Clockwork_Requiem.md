# Clockwork Requiem

Reverse Engineering | 250 points

## Challenge

A salvaged FEDRA terminal bears the remnants of a final evacuation order. Whatever happened afterward remains buried in history.

Handout: Clockwork_Requiem.cvm

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `Clockwork_Requiem.cvm` | Handout, a `CVM3` container |

## Analysis

The container is a list of big-endian TLV sections. `HEAD` describes a machine with 80 byte-sized cells and seven operations. `PROG` is a program for it, and `TERM` is the memory after the program finished. The starting memory held a frame, `CV | length | data | crc32 | padding`, so the job is to run the program backwards.

Every operation is reversible: XOR, ADD, ROL, SWAP, MIX (`a += cell[b]`), MUL by an odd number, and XORMIX (`a ^= cell[b]`). Two things get in the way:

- The instruction bytes are scrambled, and the operation order printed in `HEAD` is not the opcode numbering.
- Exported memory is also permuted and masked, which `HEAD` only hints at with the word "exported".

## Solution

First split the container into its sections:

```python
# usage: python sections.py Clockwork_Requiem.cvm sections
import struct, sys, os
b = open(sys.argv[1], 'rb').read()
o = 4
while o < len(b):
    t = b[o:o + 4]
    n = struct.unpack('>I', b[o + 4:o + 8])[0]
    open(os.path.join(sys.argv[2], t.decode() + '.bin'), 'wb').write(b[o + 8:o + 8 + n])
    o += 8 + n
```

### 1. Instruction encoding

`ASMB` pairs logical instructions with their physical bytes. The common pattern is `a ^ 0x75`, `opcode ^ 0x9e`, `b ^ 3`. Five of the 48 pairs are damaged and do not fit.

### 2. Real opcode numbers

`TRCE` has 100 runs with memory before and after. They show this numbering:

| Opcode | Operation |
|---|---|
| 0 | SWAP |
| 1 | ROL |
| 2 | ADD |
| 3 | MIX |
| 4 | XORMIX |
| 5 | MUL |
| 6 | XOR |

The machine as code. `OPM` translates the real opcode numbers to the order used in `HEAD`:

```python
# vm.py
OPM = {0: 3, 1: 2, 2: 1, 3: 4, 4: 6, 5: 5, 6: 0}

def dec(P):
    return [(OPM[P[i + 1] ^ 0x9e], P[i] ^ 0x75, P[i + 2] ^ 3) for i in range(0, len(P), 3)]

def step(s, o, a, b):
    if o == 0:
        s[a] ^= b
    elif o == 1:
        s[a] = s[a] + b & 255
    elif o == 2:
        r = b & 7
        s[a] = (s[a] << r | s[a] >> 8 - r) & 255
    elif o == 3:
        s[a], s[b] = (s[b], s[a])
    elif o == 4:
        s[a] = s[a] + s[b] & 255
    elif o == 5:
        s[a] = s[a] * (2 * b + 1) & 255
    elif o == 6:
        s[a] ^= s[b]
    else:
        raise ValueError(o)

def inv(s, o, a, b):
    if o == 0:
        s[a] ^= b
    elif o == 1:
        s[a] = s[a] - b & 255
    elif o == 2:
        r = b & 7
        s[a] = (s[a] >> r | s[a] << 8 - r) & 255
    elif o == 3:
        s[a], s[b] = (s[b], s[a])
    elif o == 4:
        s[a] = s[a] - s[b] & 255
    elif o == 5:
        s[a] = s[a] * pow(2 * b + 1, -1, 256) & 255
    elif o == 6:
        s[a] ^= s[b]
```

### 3. Export mapping

Simulate each trace. For every exported cell, look for the internal cell whose XOR difference is constant across the traces. That gives a permutation of the 80 cells plus one mask byte per cell. With it, all 100 traces match.

### 4. Run the program backwards

Undo the export on `TERM`, then apply the inverse of the 6,500 `PROG` instructions in reverse order:

```python
# usage: python invert.py sections
import sys
from collections import Counter
from vm import *
t = open(sys.argv[1] + '/TRCE.bin', 'rb').read()
p = 0
S = []
while p < len(t):
    n = t[p]
    b = t[p + 1:p + 81]
    s = list(b)
    I = dec(t[p + 81:p + 81 + 3 * n])
    e = t[p + 81 + 3 * n:p + 161 + 3 * n]
    p += 161 + 3 * n
    for i in I:
        step(s, *i)
    S.append((b, I, s, e))
M = []
for j in range(80):
    v, i, c = max(((lambda cv: (cv[1], i, cv[0]))(Counter((s[i] ^ e[j] for _, _, s, e in S)).most_common(1)[0]) for i in range(80)))
    M.append((i, c))
assert len({i for i, _ in M}) == 80

def unexp(e):
    s = [0] * 80
    for j, (i, c) in enumerate(M):
        s[i] = e[j] ^ c
    return s

s = unexp(open(sys.argv[1] + '/TERM.bin', 'rb').read())
for i in reversed(dec(open(sys.argv[1] + '/PROG.bin', 'rb').read())):
    inv(s, *i)
print(bytes(s))
```

The memory now holds a `CV` frame with a 57-byte string and a valid CRC32: `DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667`.

### 5. Archive chain

`ARCI` documents the archive format. `ARCV` holds 61 records:

```text
plain_n = inflate(cipher_n XOR SHAKE256("CR" || u32be(n) || previous answers))
```

The dispatch opens record 1. Each of records 1 to 60 has two puzzles, and their answers joined by a line feed open the next. A record holds tagged fields with the puzzle text and data files. Titles start repeating at record 40, so the earlier solvers can be reused from there.

```python
# arc.py
import sys, struct, hashlib, zlib

def records(b):
    o = 0
    while o < len(b):
        n = struct.unpack('>I', b[o:o + 4])[0]
        yield b[o + 4:o + 4 + n]
        o += 4 + n

def opn(ct, seq, prev):
    k = hashlib.shake_256(b'CR' + struct.pack('>I', seq) + prev).digest(len(ct))
    x = (int.from_bytes(ct, 'big') ^ int.from_bytes(k, 'big')).to_bytes(len(ct), 'big')
    return zlib.decompressobj().decompress(x, 1 << 26)

def tlv(p):
    o = 4
    r = []
    while o < len(p):
        n = struct.unpack('>I', p[o + 4:o + 8])[0]
        r.append((p[o:o + 4].decode('latin1'), p[o + 8:o + 8 + n]))
        o += 8 + n
    return r

# usage: python arc.py sections   (opens record 1)
if __name__ == '__main__':
    R = list(records(open(sys.argv[1] + '/ARCV.bin', 'rb').read()))
    prev = b'DISPATCH-9927B37413FDF6BD03939E75862524944384AA9E80D74667'
    for t, v in tlv(opn(R[0], 1, prev)):
        print(t, len(v), v[:300])
```

| # | Puzzles | # | Puzzles |
|---|---|---|---|
| 1 | Interaction Ghost / Exponent Ledger | 31 | Feedback Cell / Sequence Alignment |
| 2 | Rotated Bit Bus / Binary Lattice | 32 | Network Projection / Reservoir Relay |
| 3 | Split Codeword / Reordered Alphabet | 33 | Sable Grammar: Fractured Dialects / Stripe Morgue |
| 4 | Interference Spectrum / Quiet Carrier: Overlapping Frames | 34 | Fractional Press / Prism Matrix |
| 5 | Numbered Shares / Circular Multiplication | 35 | Postfix Scriptorium / Spectrum Card |
| 6 | Rational Refraction / Affine Transport | 36 | Field of Mirrors / Balanced Severance |
| 7 | Composite Register / Triangular Function | 37 | Subset Transcript / Reversible Loom |
| 8 | Resonance Kernel / Packed Oracle | 38 | Carry Cipher / Fragmented Seating |
| 9 | Sheared Codebook / Locked Circuit: Clockwork Labyrinth | 39 | Latent Channel / Column Cipher |
| 10 | Textile Codec / Projective Alphabet | 40 | Congruence Matrix / Two Half-Rounds |
| 11 | Serpentine Film / Black Pendulum: Phantom Clock | 41 | Exponent Ledger / Residue Chronicle |
| 12 | Residue Chronicle / Factory Interlock | 42 | Projective Alphabet / Cipher Cages |
| 13 | Feedback Alphabet / Single-Pass Itinerary | 43 | State Bus / Postfix Scriptorium |
| 14 | Clockwork Oracle: Scrambled Register Bus / Mixed Radix | 44 | Numbered Shares / Threefold Budget |
| 15 | Erased Stripes / Weighted Syntax | 45 | Column Cipher / Circular Multiplication |
| 16 | Lane Permutation / Archive of Echoes: Broken Directory | 46 | Blackout Timetable / Broken Telegraph: Lost Codebook |
| 17 | Serial Operators / Adjacent Powers | 47 | Calibration Film / Root Register |
| 18 | Broken Telegraph: Lost Codebook / Nonlinear Parity | 48 | Prism Matrix / Overlapping Export |
| 19 | Polyform Foundry / Integer Lifts | 49 | Reversible Loom / Latent Channel |
| 20 | Transposed Bitplanes / Root Register | 50 | Feedback Alphabet / Lane Permutation |
| 21 | Calibration Film / Blackout Timetable | 51 | Coupled Placement / Ghost Instrument: Coupled Sensors |
| 22 | Parity Cathedral: Twin Choirs / Scarred Inscription | 52 | Spectrum Card / Polyform Foundry |
| 23 | Frozen Recurrence / Cipher Cages | 53 | Feedback Cell / Affine Transport |
| 24 | Two Half-Rounds / Phase Mesh | 54 | Fractional Press / Congruence Matrix |
| 25 | Matching Vault / Trellis Echo | 55 | Unglossed Register / Field of Mirrors |
| 26 | Projection Calc / State Echo | 56 | Frozen Recurrence / Clockwork Oracle: Scrambled Register Bus |
| 27 | Threefold Budget / Ghost Instrument: Coupled Sensors | 57 | Resonance Kernel / Sable Grammar: Fractured Dialects |
| 28 | Unglossed Register / State Bus | 58 | Quiet Carrier: Overlapping Frames / Nonlinear Parity |
| 29 | Overlapping Export / Unwritten Parities | 59 | Projection Calc / Differential Stream |
| 30 | Coupled Placement / Differential Stream | 60 | Single-Pass Itinerary / Serial Operators |

Three of these solvers are shown here. The others are not covered in code.

Interaction Ghost (record 1): a linear model with one hidden product term and some corrupted rows. Random 8-row subsets are solved for every candidate pair of features, and the model that fits at least 28 rows wins:

```python
import sys, json
d = json.load(open(sys.argv[1]))  # samples.json
import itertools, random, numpy as np
X = np.array([r['features'] for r in d['rows']])
y = np.array([r['output'] for r in d['rows']])
sols = set()
rng = random.Random(1)
for i, j in itertools.combinations(range(6), 2):
    A = np.column_stack([np.ones(len(X)), X, X[:, i] * X[:, j]]).astype(float)
    idx = np.array([rng.sample(range(len(X)), 8) for _ in range(6000)])
    M = A[idx]
    ok = abs(np.linalg.det(M)) > 1
    S = np.rint(np.linalg.solve(M[ok], y[idx[ok]].astype(float)[..., None])[..., 0])
    c = (A @ S.T == y[:, None]).sum(0)
    b = c.argmax()
    if c[b] >= 28:
        sols.add((i, j, tuple((int(v) for v in S[b])), tuple((int(k) for k in np.where(A @ S[b] != y)[0]))))
    print(i, j, c[b])
print(sols)
(i, j, s, bad), = sols
a1 = '|'.join([f'{i},{j}', ','.join(map(str, s)), ','.join(d['rows'][k]['id'] for k in bad)])
print(a1)
```

Exponent Ledger (record 1): discrete logarithms modulo 65537 by table lookup, then an inverse exponent per position:

```python
import sys, json, hashlib
o = json.load(open(sys.argv[1]))  # observations.json
p = 65537
L = {pow(3, k, p): k for k in range(65536)}
e = [L[v] for _, v in o['calibration']]
a2 = ''.join((chr(pow(t, pow(e[k % 8], -1, 65536), p)) for k, t in enumerate(o['target'])))
print(a2, hashlib.sha256(a2.encode()).hexdigest() == o['answer_sha256'])
```

Rotated Bit Bus (record 2): every output bit is one input bit, possibly inverted. The best match over the probes gives the wiring:

```python
import sys, json
d = json.load(open(sys.argv[1]))  # observations.json
P = d['probes']
src = []
for o in range(32):
    v, i, c = max((max(((sum(((x >> i ^ y >> o) & 1 == c for x, y in P)), i, c) for c in (0, 1))) for i in range(32)))
    src.append((i, c))
    print(v, end=' ')

def inv(y):
    return sum(((y >> o & 1 ^ c) << i for o, (i, c) in enumerate(src)))

tk = [k for k in d if k != 'probes' and isinstance(d[k], list)][0]
a1 = b''.join((inv(y).to_bytes(4, 'little') for y in d[tk])).decode()
print(a1)
```

Record 61 is the flag.

## Flag

`BYPASS_CTF{clockwork_requiem_f38c7f1ac5e4b2e2c79f95b27d2120c6}`

## Verification and dead ends

A second pass over the stored answers confirmed that:

- all 100 traces reproduce exactly
- the recovered frame has a valid CRC32
- running the program forwards from that frame gives `TERM` again
- all 61 records decrypt and inflate completely

The main trap is `HEAD`. Numbering the opcodes in the order it lists them gives the wrong machine, and the traces are what expose it. The damaged `ASMB` pairs have to be outvoted.
