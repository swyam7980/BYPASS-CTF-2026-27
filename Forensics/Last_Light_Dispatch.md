# Last Light Dispatch

Forensics | 200 points

## Challenge

Author: jasuskixd

The final exchange between two quarantine-zone relay stations was recovered from a damaged field recorder. Neither station answered again.

Handout: Last_Light_Dispatch.pcap

Flag format: `BYPASS_CTF{...}`

## Files

- `Last_Light_Dispatch.pcap` (about 1.6 MB): one UDP flow, sent as shuffled IPv4 fragments.

## Analysis

The capture is a container for a chain of puzzles. Each UDP datagram is split into two IP fragments and the fragments are out of order. After reassembly there are four kinds of payload:

| Magic | Content |
|---|---|
| `LDC3` | a JSON protocol card |
| `LDP3` | the seed dispatch, in parts |
| `LDA3` | 55 numbered encrypted sequences, in chunks |
| `FILL` | noise |

Every datagram ends with a CRC32. Some datagrams are damaged and have to be dropped.

Each sequence is compressed and XORed with a keystream derived from the answers to the one before it, so they can only be opened in order.

## Solution

### 1. Reassemble the capture

The script groups fragments by IP ID, sorts them by offset, checks the trailing CRC32 and discards bad datagrams. The `LDA3` chunks are joined into one file per sequence (`mXXXX.bin`).

```python
# usage: python extract.py Last_Light_Dispatch.pcap data
import struct, sys, collections, zlib, os
d = open(sys.argv[1], 'rb').read()
out = sys.argv[2]
o = 24
F = collections.defaultdict(list)
while o < len(d):
    c = struct.unpack('<I', d[o + 8:o + 12])[0]
    ip = d[o + 30:o + 16 + c]
    o += 16 + c
    f = struct.unpack('>H', ip[6:8])[0]
    L = struct.unpack('>H', ip[2:4])[0]
    F[ip[4:6].hex()].append(((f & 0x1fff) * 8, ip[20:L]))
M = collections.defaultdict(dict)
P = {}
for i, v in sorted(F.items()):
    p = b''.join((x[1] for x in sorted(v)))[8:]
    ok = zlib.crc32(p[:-4]) == int.from_bytes(p[-4:], 'big')
    if p[:4] == b'LDA3':
        if ok:
            m, k, t, l = struct.unpack('>4H', p[4:12])
            assert k not in M[m] or M[m][k] == p[12:-4]
            M[m][k] = p[12:-4]
    elif p[:4] == b'LDP3':
        print(i, ok, p.hex())
    elif p[:4] == b'LDC3':
        print(ok, p[4:].decode('latin1'))
    if p[:4] == b'LDP3' and ok:
        P[struct.unpack('>H', p[6:8])[0]] = p[12:-4]
for m in M:
    open(os.path.join(out, f'm{m:04x}.bin'), 'wb').write(b''.join((M[m][k] for k in sorted(M[m]))))
z = b''.join((P[k] for k in sorted(P)))
print(sorted(P), z.hex())
print(zlib.decompress(z))
```

### 2. Recover the seed

Parts 1 and 3 of the `LDP3` message each exist in two versions, and both versions have a valid CRC. The script tries the four combinations, with the parts copied from the output of the step above:

```python
import zlib
H = bytes.fromhex
for a in ('4cee0474791e0b447f26da7f', '0280f4a62366bb5348018a6f'):
    for b in ('731e8c4a214e53e9123a47aa', '041dc1a214f3252f0321bf0f'):
        z = H('789c05c1c10d80400804c08a') + H(a) + H('2dcee4fd3eebe3b52518d251') + H(b) + H('1a064d7747c3174d7f98480d8f')
        try:
            print(zlib.decompressobj(-15).decompress(z[2:]))
        except Exception as e:
            print(e)
```

Only one is a valid stream:

```
DISPATCH-D8CB3FBE116CBED3C87543FE3C9C0D44580C54298F89AC54
```

### 3. Walk the chain

The key for a sequence is SHAKE256 over `LL`, the sequence number and `prev`. `prev` is the seed for sequence 1. For later sequences it is the previous answers joined by a line feed. In this module `aNN.txt` holds the answers to sequence NN, and `a00.txt` holds the seed:

```python
# lib.py
import zlib, hashlib, struct, json, os
D = 'data'

def dec(n):
    prev = open(f'{D}/a{n - 1:02d}.txt', 'rb').read()
    c = open(f'{D}/m{n:04x}.bin', 'rb').read()
    k = hashlib.shake_256(b'LL' + struct.pack('>I', n) + prev).digest(len(c))
    return zlib.decompress(bytes((x ^ y for x, y in zip(c, k))))

def recs(n):
    r = dec(n)
    if r[:4] != b'LNP3':
        return r
    o = 4
    R = []
    while o < len(r):
        l = struct.unpack('<I', r[o:o + 4])[0]
        R.append(json.loads(r[o + 4:o + 4 + l]))
        o += 4 + l
    return R

def obs(n):
    return [{x['name']: x.get('json', x) for x in r['observations']} for r in recs(n)]

def save(n, ans):
    a = '\n'.join(ans)
    open(f'{D}/a{n:02d}.txt', 'wb').write(a.encode())
    try:
        recs(n + 1)
    except zlib.error as e:
        print('WRONG', e)
        os.remove(f'{D}/a{n:02d}.txt')
```

Sequences 1 to 54 hold two puzzles each. When a solver saves its answers, `save` tries to open the next sequence and deletes the answer file if that fails.

Some of the puzzles:

| Sequence | Puzzle | Method in the script |
|---|---|---|
| 1 | Cheapest path through an automaton, and a scrambled bit bus | Backward dynamic programming; majority vote per bit |
| 40 | Tones in a WAV recording | Correlation against candidate frequencies |
| 41 | Affine recurrence with false probes, and a nonogram with missing clues | Robust fit, then running it backwards; pattern enumeration |
| 42, 54 | Merchant and clearing records | Clock offset correction, then matching payments to credits |
| 45 | Tie points with false readings | Exact quadratic fit by consensus |
| 46 | Item selection with fixed totals | Meet in the middle |
| 48 | Phase differences on a mesh | Majority vote over two-step paths |

Two of the 54 solvers are shown here. The others are not covered in code.

Sequence 46 is an item selection with fixed totals, solved by meeting in the middle, and a point cloud alignment, solved by voting on the translation for each signed axis permutation:

```python
import lib, collections, itertools
J = lambda v: ','.join(map(str, v))
A, B = lib.obs(46)
d = A['inventory.json']
I = d['items']
cl = sorted({x['class'] for x in I})
print(cl)

def gen(I):
    r = [(0, 0, ())]
    for x in I:
        r += [(a + x['mass'], b + x['flux'], z + (x,)) for a, b, z in r]
    return r

D = collections.defaultdict(list)
for a, b, z in gen(I[:18]):
    D[a, b].append(z)
S = []
for a, b, z in gen(I[18:]):
    for y in D.get((d['total_mass'] - a, d['total_flux'] - b), ()):
        w = y + z
        if [sum((x['class'] == c for x in w)) for c in range(cl[0], cl[0] + 5)] == d['class_counts']:
            S.append(J(sorted((x['id'] for x in w))))
print(S)
e = B['clouds.json']
out = []
for s in sorted(e['scans'], key=lambda s: s['id']):
    b = []
    for pm in itertools.permutations(range(3)):
        for sg in itertools.product((1, -1), repeat=3):
            w = collections.Counter((tuple((g[i] - sg[i] * q[pm[i]] for i in range(3))) for g in e['global'] for q in s['points'])).most_common(1)[0]
            b.append((w[1], pm + sg + w[0]))
    b.sort(reverse=True)
    print(s['id'], b[:2])
    out.append(s['id'] + ':' + J(b[0][1]))
lib.save(46, [S[0], ';'.join(out)])
```

Sequence 48 is a mesh of phase differences with some false readings, and a scan whose rows are stored in alternating directions:

```python
import lib, collections, hashlib
J = lambda v: ','.join(map(str, v))
A, B = lib.obs(48)
m = A['phase-mesh.json']
p = m['modulus']
D = {}
for r in m['readings']:
    D[r['a'], r['b']] = r['delta']
    D[r['b'], r['a']] = -r['delta']
r0, v0 = m['anchor']
N = m['nodes']
ph = {r0: v0}
for n in N:
    if n != r0:
        ph[n] = collections.Counter(((v0 + D[r0, k] + D[k, n]) % p for k in N if k not in (r0, n))).most_common(1)[0][0]
for _ in range(5):
    for n in N:
        if n != r0:
            ph[n] = collections.Counter(((ph[k] + D[k, n]) % p for k in N if k != n)).most_common(1)[0][0]
bad = sorted((r['id'] for r in m['readings'] if (ph[r['b']] - ph[r['a']] - r['delta']) % p))
print(len(bad))
o = B['observations.json']
G = {}
for y, px, k in o['rows']:
    px = [q ^ k ^ 17 for q in px]
    G[y] = px[::-1] if y % 2 else px
fl = [v for y in sorted(G) for v in G[y]]
z = ''.join((o['alphabet'][fl[i]] for i in o['indices']))
print(z, hashlib.sha256(z.encode()).hexdigest() == o['answer_sha256'])
lib.save(48, [J((ph[n] for n in N)) + '|' + J(bad), z])
```

### 4. Read the last sequence

Sequence 55 decompresses straight to the flag.

## Flag

```
BYPASS_CTF{last_light_dispatch_bc8fe783552f2afacf5b184c5fdb749d}
```

## Verification and dead ends

Verified:

- All 55 layers were decrypted again from the saved answers. The first 54 have the expected `LNP3` header and the last one matches the flag format.
- Many puzzles also carry a SHA-256 of the answer, which the solvers compare.

Decoys:

- `FILL` datagrams, datagrams with a bad CRC, and the alternative versions of seed parts 1 and 3. The CRC alone cannot separate those alternatives; the zlib check does.

Unresolved:

- The protocol card has an `anchor_sha256` value that does not match the seed text. The reason was not found. The chain opens without it.
