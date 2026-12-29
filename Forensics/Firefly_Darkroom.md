# Firefly Darkroom

Forensics | 150 points

## Challenge

A hidden Firefly laboratory yielded two sets of photographic exposures from shortly before its evacuation. Both appear to depict the same scenes, yet the images differ in orientation, color and certain unexpectedly small details. Someone may have used the second exposure to preserve information that could not safely be written down. The surviving photographs hold enough evidence to investigate what was changed.

Handout: Firefly_Darkroom.bmp

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `Firefly_Darkroom.bmp` | Handout. A small BMP with a large data trailer |

## Analysis

The BMP header claims 39,798 bytes, but the file has 641,826. The rest is a `SNTRAIL1` trailer made of a JSON specification followed by an encrypted archive.

The visible image is a strip of 12 pairs of 23x23 panels. In each pair the second panel is the first one after a rotation or reflection, a cyclic shift, a colour channel swap and a constant offset per channel. Once those are undone, the leftover differences of +1 and -1 are the hidden data. These are the "unexpectedly small details" in the description.

## Solution

### 1. Align the panels

The JSON lists nine anchor points per pair, which are matching coordinates in the two panels. The script tries all eight orientations and keeps the one where every anchor agrees on a single shift. It then tries the six channel orders and keeps the one where every anchor agrees on the offsets. Exactly one combination fits each pair.

### 2. Read the token

Each panel also has 40 readout positions. The channel to read at each is `(row + column) % 3`. A difference of +1 is a 1 bit and -1 (255) is a 0 bit. Twelve panels of 40 bits give 60 bytes.

### 3. Decrypt the second image

The key is the SHA-256 of the token written as a hex string. An HMAC-SHA256 stream over nonce and counter is XORed with the archive, and the result is inflated to a second BMP.

Steps 1 to 3 as code:

```python
# usage: python solve.py Firefly_Darkroom.bmp   (writes stage2.bmp)
import sys, json, struct, hashlib, hmac, zlib
from itertools import permutations
from collections import Counter
from PIL import Image
d = open(sys.argv[1], 'rb').read()
t = d[39798:]
n = struct.unpack('<I', t[8:12])[0]
J = json.loads(t[12:12 + n])
ct = t[12 + n:]
im = Image.open(sys.argv[1]).convert('RGB')
px = im.load()
N = 23
M = 22
D = [lambda r, c: (r, c), lambda r, c: (c, M - r), lambda r, c: (M - r, M - c), lambda r, c: (M - c, r), lambda r, c: (r, M - c), lambda r, c: (M - r, c), lambda r, c: (c, r), lambda r, c: (M - c, M - r)]
tok = b''
for p in J['panels']:
    x0 = 48 * p['panel']
    sols = []
    A = lambda r, c: px[x0 + c, r]
    B = lambda r, c: px[x0 + 25 + c, r]
    for k, f in enumerate(D):
        s = {((a[2] - f(a[0], a[1])[0]) % N, (a[3] - f(a[0], a[1])[1]) % N) for a in p['anchors']}
        if len(s) != 1:
            continue
        sr, sc = s.pop()
        g = lambda r, c: ((f(r, c)[0] + sr) % N, (f(r, c)[1] + sc) % N)
        for P in permutations(range(3)):
            off = [{(B(a[2], a[3])[P[i]] - A(a[0], a[1])[i]) % 256 for a in p['anchors']} for i in range(3)]
            if any((len(o) != 1 for o in off)):
                continue
            off = [o.pop() for o in off]
            diff = lambda r, c, i: (B(*g(r, c))[P[i]] - A(r, c)[i] - off[i]) % 256
            bits = [diff(r, c, (r + c) % 3) for r, c in p['readout_positions']]
            h = Counter((diff(r, c, i) for r in range(N) for c in range(N) for i in range(3)))
            sols.append(bits)
            print(p['panel'], k, (sr, sc), P, off, Counter(bits), h.most_common(4))
    assert len(sols) == 1 and set(sols[0]) <= {1, 255}
    b = ''.join(('1' if v == 1 else '0' for v in sols[0]))
    tok += int(b, 2).to_bytes(len(b) // 8, 'big')
token = tok.hex()
print('token', token)
a = J['archive']
key = hashlib.sha256(token.encode()).digest()
no = bytes.fromhex(a['nonce'])
ks = b''.join((hmac.digest(key, no + struct.pack('>I', i), 'sha256') for i in range(len(ct) // 32 + 1)))
out = zlib.decompress(bytes((x ^ y for x, y in zip(ct, ks))))
print(len(out) == a['bytes'], hashlib.sha256(out).hexdigest() == a['sha256'], out[:64].hex())
open('stage2.bmp', 'wb').write(out)
```

### 4. Read the second image

The second BMP has two 128x128 halves. Comparing their blue channels at a regular grid gives 19 rows of 24 bits. Each row has a calibration cell at x=1, and its value is XORed into the rest of the row.

The 57 bytes are a `DISPATCH-...` string, and its CRC32 matches the one stored in the image's own `BMF3` trailer.

### 5. Packet chain

That trailer has 19 packets:

```text
plain_n = inflate(cipher_n XOR SHAKE256("SN" || u32be(n) || previous answers))
```

The dispatch opens packet 1. Packets 1 to 18 hold two puzzles each, and the two answers joined by a line feed open the next one. The script below reads the dispatch and opens as many packets as there are answer files:

```python
# usage: python chain.py stage2.bmp answers   (answers/01.txt, 02.txt, ...)
import sys, struct, json, hashlib, zlib, os
d = open(sys.argv[1], 'rb').read()
t = d[98358:]
n = struct.unpack('>I', t[4:8])[0]
J = json.loads(t[8:8 + n])
p = 8 + n
pk = []
while p < len(t):
    L = struct.unpack('>I', t[p:p + 4])[0]
    pk.append(t[p + 4:p + 4 + L])
    p += 4 + L
ch = lambda x, y: int(d[54 + y * 768 + x * 3] != d[54 + y * 768 + (x + 128) * 3])
b = ''
for r in range(19):
    c = ch(1, 4 + 6 * r)
    b += ''.join((str(ch(3 + 5 * k, 4 + 6 * r) ^ c) for k in range(24)))
prev = int(b, 2).to_bytes(57, 'big')
assert zlib.crc32(prev) == J['dispatch_crc']
for i, c in enumerate(pk, 1):
    ks = hashlib.shake_256(b'SN' + struct.pack('>I', i) + prev).digest(len(c))
    s = zlib.decompress(bytes(x ^ y for x, y in zip(c, ks))).decode()
    open(f'rec{i:02}.html', 'w', encoding='utf-8', newline='').write(s)
    a = f'{sys.argv[2]}/{i:02}.txt'
    if not os.path.exists(a):
        break
    prev = open(a, encoding='utf-8').read().strip('\n').encode()
```

Each packet is an HTML page with one `<article>` per puzzle and the data in `<script type="application/json">` blocks.

| # | Puzzles | # | Puzzles |
|---|---|---|---|
| 1 | Fragmented Seating / Projection Calc | 10 | Serpentine Film / Glass Orchard: False Plates |
| 2 | Calibration Film / Composite Register | 11 | Interaction Ghost / Sequence Alignment |
| 3 | Unwritten Parities / Walking Survey | 12 | Trajectory Forge / Circular Multiplication |
| 4 | Anonymous Scans / Overlapping Export | 13 | Cold Constellation: Twin Plates / Binary Lattice |
| 5 | Meridian Ash: Broken Datum / Network Projection | 14 | Phase Mesh / Three-Plane Watermark |
| 6 | Relative Datum / Rotated Bit Bus | 15 | Perspective Survey / Hidden Dendrite |
| 7 | Mosaic of Salt: Damaged Tesserae / Shifted Scanlines | 16 | Sheared Codebook / Stripe Morgue |
| 8 | Interference Spectrum / Scarred Inscription | 17 | Coupled Placement / Transposed Bitplanes |
| 9 | Matching Vault / Anonymous Landmarks | 18 | Polyform Foundry / Fracture Plane |

As an example, packet 14. Phase Mesh takes a majority vote over neighbours until the phases settle. Three-Plane Watermark reads the parity of the three colour channels at the fiducial positions. The two input files are the JSON blocks of the two articles:

```python
import json, base64, hashlib
from collections import Counter, defaultdict
s = json.load(open('p14_0.json'))[0]['json']
p = s['modulus']
r0, v0 = s['anchor']
G = defaultdict(list)
for e in s['readings']:
    G[e['a']].append((e['b'], -e['delta']))
    G[e['b']].append((e['a'], e['delta']))
ph = {r0: v0}
ph.update({b: (v0 - d) % p for b, d in G[r0]})
for _ in range(30):
    nw = {n: v0 if n == r0 else Counter(((ph[m] + d) % p for m, d in G[n])).most_common(1)[0][0] for n in s['nodes']}
    if nw == ph:
        break
    ph = nw
bad = sorted((e['id'] for e in s['readings'] if (ph[e['b']] - ph[e['a']] - e['delta']) % p))
print(len(bad))
assert len(bad) == s['faults']
a1 = ','.join((str(ph[n]) for n in s['nodes'])) + '|' + ','.join(bad)
o = json.load(open('p14_1.json'))[0]['json']
R = base64.b64decode(o['rgb'])
for sw in (0, 1):
    b = ''
    for q in o['fiducials']:
        x, y = q[::-1] if sw else q
        i = 3 * (y * 32 + x)
        b += str((R[i] ^ R[i + 1] ^ R[i + 2]) & 1)
    m = int(b, 2).to_bytes(len(b) // 8, 'big').rstrip(b'\x00')
    h = hashlib.sha256(m).hexdigest() == o['answer_sha256']
    print(m, h)
    if h:
        a2 = m.decode()
print(a1)
```

The solvers for the other packets are not covered here.

Packet 19 is the flag.

## Flag

`BYPASS_CTF{wh47_7h3_l19h7_l3f7_83h1nd}`

## Verification and dead ends

- The script asserts that each panel pair has exactly one valid alignment and that every readout is +1 or -1.
- The second BMP matches the size and SHA-256 in the trailer.
- The dispatch matches its CRC32.
- Each packet inflates only if the previous answers are right, which checks all 18 answer pairs.
