# Ferrite Cathedral

Cryptography | 250 points

## Challenge

Author: jasuskixd

Beneath an abandoned hospital lies the sealed transcript of a forgotten Firefly experiment. Its researchers never returned.

Handout: Ferrite_Cathedral.json

Flag format: `BYPASS_CTF{...}`

## Files

- `Ferrite_Cathedral.json` (about 1.5 MB): a "bench" of arithmetic rows, two streams of calibration and sample data, and an archive of 61 encrypted entries.

## Analysis

The handout has two layers. The numeric part (bench and streams) hides a dispatch token behind polynomials over a prime field. The archive is a chain: each entry is compressed, then XORed with a SHAKE256 keystream that depends on the entry number and the answers to the previous entry. The token opens entry 1, the answers to entry 1 open entry 2, and so on up to entry 61.

It has the same design as Obsidian Lattice from the same CTF. The differences are the domain string (`FC`) and the number of entries, and the puzzle types repeat too, so the solvers for that challenge can be reused.

## Solution

### 1. Recover the dispatch token

1. Each bench row `(a, b, c, v)` should satisfy `a*b + c = v (mod p)`. Taking GCDs of `a*b + c - v` over triples of rows gives `p = 65539`. Rows 0, 6 and 12 are false.
2. In each stream the calibration points give two linear maps, `tag = t0 + t1*x` and `export = a*y + b`. These are fitted by majority vote because some points are wrong.
3. Every sample then gives the sum `S` and product `P` of two unknown values. Solving `t^2 - S*t + P = 0` returns the unordered pair `{f(x), g(x)}`.
4. RANSAC separates the pairs into two degree-9 polynomials per stream. In each stream, 4 samples have no square root and 3 more do not fit. All of those are decoys.
5. The coefficients, packed as `f0 g0 f1 g1` in big-endian 16-bit words, form a two-byte length (57), the data and a CRC32. The CRC matches.

```python
# usage: python stage0.py Ferrite_Cathedral.json polys.json
import json, sys, math, random, itertools, zlib
from collections import Counter
d = json.load(open(sys.argv[1]))
B = d['bench']
C = Counter()
for r in itertools.combinations(B, 3):
    g = 0
    for a, b, c, v in r:
        g = math.gcd(g, a * b + c - v)
    if g > 65535:
        C[g] += 1
p = C.most_common(1)[0][0]
print('p', p, C.most_common(3), [i for i, (a, b, c, v) in enumerate(B) if (a * b + c - v) % p])

def robust_lin(pts):
    best = None
    for (x1, y1), (x2, y2) in itertools.combinations(pts, 2):
        if x1 == x2:
            continue
        m = (y2 - y1) * pow(x2 - x1, -1, p) % p
        c = (y1 - m * x1) % p
        n = sum(((c + m * x) % p == y for x, y in pts))
        if not best or n > best[0]:
            best = (n, c, m)
    return best

def ev(f, x):
    r = 0
    for c in reversed(f):
        r = (r * x + c) % p
    return r

def interp(pts):
    n = len(pts)
    A = [[pow(x, j, p) for j in range(n)] + [y] for x, y in pts]
    for i in range(n):
        piv = next((r for r in range(i, n) if A[r][i]))
        A[i], A[piv] = (A[piv], A[i])
        iv = pow(A[i][i], -1, p)
        A[i] = [v * iv % p for v in A[i]]
        for r in range(n):
            if r != i and A[r][i]:
                f = A[r][i]
                A[r] = [(u - f * v) % p for u, v in zip(A[r], A[i])]
    return [A[i][n] for i in range(n)]

def sqrtm(a):
    a %= p
    if a == 0:
        return 0
    if pow(a, (p - 1) // 2, p) != 1:
        return None
    from sympy import sqrt_mod
    return sqrt_mod(a, p)

D = d['degree']
i2 = pow(2, -1, p)
out = []
for si, s in enumerate(d['streams']):
    cal = s['calibration']
    nt, t0, t1 = robust_lin([(x, t) for x, t, y, e in cal])
    ne, eb, ea = robust_lin([(y, e) for x, t, y, e in cal])
    print('stream', si, 'tag', nt, t0, t1, 'exp', ne, ea, eb)
    t1i = pow(t1, -1, p)
    eai = pow(ea, -1, p)
    pairs = []
    for k, (t, es, ep) in enumerate(s['samples']):
        x = (t - t0) * t1i % p
        S = (es - eb) * eai % p
        P = (ep - eb) * eai % p
        r = sqrtm(S * S - 4 * P)
        if r is None:
            continue
        pairs.append((x, (S + r) * i2 % p, (S - r) * i2 % p))
    print(' valid', len(pairs), 'of', len(s['samples']))
    best = None
    for it in range(20000):
        sub = random.sample(pairs, D + 1)
        f = interp([(x, random.choice((u, v))) for x, u, v in sub])
        n = sum((ev(f, x) in (u, v) for x, u, v in pairs))
        if not best or n > best[0]:
            best = (n, f)
            if n >= len(pairs) - 10:
                break
    n, f = best
    oth = [(x, (u + v - ev(f, x)) % p) for x, u, v in pairs if ev(f, x) in (u, v)]
    best2 = None
    for it in range(5000):
        g = interp(random.sample(oth, D + 1))
        m = sum((ev(g, x) == y for x, y in oth))
        if not best2 or m > best2[0]:
            best2 = (m, g)
    print(' f fits', n, 'g fits', best2[0], len(oth))
    out.append((f, best2[1]))
json.dump(out, open(sys.argv[2], 'w'))
for f, g in out:
    for name, ps in (('f', f), ('g', g)):
        print(name, ps)
```

The packing step tries the possible coefficient orders until the CRC matches:

```python
# usage: python pack.py polys.json dispatch.txt
import json, sys, zlib, itertools
P = json.load(open(sys.argv[1]))
polys = [P[0][0], P[0][1], P[1][0], P[1][1]]
for perm in itertools.permutations(range(4)):
    for inter in (0, 1):
        if inter:
            cs = [polys[i][k] for k in range(10) for i in perm]
        else:
            cs = [c for i in perm for c in polys[i]]
        if any((c > 65535 for c in cs)):
            continue
        b = b''.join((c.to_bytes(2, 'big') for c in cs))
        L = int.from_bytes(b[:2], 'big')
        data = b[2:2 + L]
        if 2 + L + 4 <= len(b) and zlib.crc32(data) == int.from_bytes(b[2 + L:6 + L], 'big'):
            print(perm, inter, data)
            open(sys.argv[2], 'wb').write(data)
```

Result:

```
DISPATCH-25D0FD8734BF3B6409507403047B838CF947AA98237AC0F2
```

### 2. Open the chain

```python
# usage: python dec.py Ferrite_Cathedral.json N prevfile outfile
import json, sys, hashlib, zlib
d = json.load(open(sys.argv[1]))
n = int(sys.argv[2])
prev = open(sys.argv[3], 'rb').read()
ct = bytes.fromhex(d['archive']['entries'][n - 1])
ks = hashlib.shake_256(b'FC' + n.to_bytes(4, 'big') + prev).digest(len(ct))
x = bytes((a ^ b for a, b in zip(ct, ks)))
pt = zlib.decompress(x)
open(sys.argv[4], 'wb').write(pt)
```

`prev` is the dispatch token for entry 1. After that it is the two answers from the previous entry joined by a newline.

### 3. Solve the 60 puzzle entries

Entries 1 to 60 hold two puzzles each. For each entry:

1. Look up each puzzle by title and find the Obsidian Lattice puzzle with the same title.
2. Run the solver for that puzzle on the new data. Two of those solvers have an ambiguous option with two possible values, so both are tried.
3. Test every pair of candidate answers and keep the one that makes entry N+1 decompress.

The last step, where `cands` holds the list of candidate answers for each of the two puzzles and `ct` is the ciphertext of entry N+1:

```python
import itertools, hashlib, zlib

def advance(cands, ct, N):
    for combo in itertools.product(*cands):
        prev = '\n'.join(combo).encode()
        ks = hashlib.shake_256(b'FC' + (N + 1).to_bytes(4, 'big') + prev).digest(len(ct))
        try:
            pt = zlib.decompress(bytes(a ^ b for a, b in zip(ct, ks)))
        except Exception:
            continue
        return prev, pt
```

The individual puzzle solvers are not covered here. The Obsidian Lattice writeup shows a few of them.

The titles cover these areas, grouped loosely:

| Area | Examples |
|---|---|
| Finite fields and coding | Unwritten Parities, Split Codeword, Numbered Shares, Erased Stripes |
| Cipher and stream recovery | Carry Cipher, Two Half-Rounds, Differential Stream, Feedback Alphabet |
| Signals and media | Quiet Carrier, Resonance Kernel, Serpentine Film, Broken Telegraph |
| Machines and buses | Scrambled Register Bus, Reversible Loom, State Bus, Rotated Bit Bus |
| Logic and optimisation | Cipher Cages, Fragmented Seating, Coupled Placement, Matching Vault |

From entry 38 onwards the titles are ones that appeared earlier in the chain, with new data.

### 4. Read the last entry

Entry 61 is not a puzzle. Its plaintext is the flag.

## Flag

```
BYPASS_CTF{ferrite_cathedral_37dce52831380bc71f42511bdab8c12c}
```

## Verification and dead ends

Verified:

- The dispatch token carries its own CRC32, and it matches.
- Each pair of answers is confirmed by the next entry: with a wrong pair the keystream is wrong and zlib rejects the data.
- Entry 61 decrypts to a string in the flag format.

Decoys:

- The three false bench rows, the false calibration points and the seven bad samples per stream. An exact fit over all the data fails, so each fit has to tolerate outliers.
