# FEDRA Blackout Logs

Forensics, 150 points

## Challenge

> When Boston’s quarantine zone lost power, FEDRA personnel abandoned a storage device containing their final operational records. Parts of the device are unreadable, while other sections contain overlapping copies of the same information. A surviving record of the last completed operation may still exist among the damaged blocks. The challenge is to piece together what the personnel intended to preserve.

Handout: `FEDRA_Blackout_Logs.img`. No remote target.

## Analysis

The 1.4 MB image starts with a `BLKCAP7` header and a JSON description, followed by 1040-byte `BSEC` records with damaged areas in between. There are three layers, and each one describes the next.

Layer 1, the field drive. The JSON header gives the record layout (`BSEC`, physical tag, generation, kind, size, 1024-byte body, CRC32) and the rules:

- Physical tags are logical addresses passed through a fixed bit permutation and XOR mask. Calibration pairs `[logical, physical]` are supplied. The map is affine over GF(2), so `tag(l) = X ^ XOR of (m[2^i] ^ X)` over the set bits of `l`, where `X = tag(0)`.
- Metadata is a tree: kind 5 (root children), then kind 4, then kind 3 extent lists. Each reference is `[logical, generation, SHA256 of body]`.
- Each extent has five data lanes (kind 1) and one XOR parity sector (kind 2). Exactly one data lane is missing, and the extent's SHA-256 covers all five lanes.
- CRC-valid records from older generations are stale copies. These are the "overlapping copies" in the description.

Layer 2, the archive. The inflated archive is made of 512-byte sectors holding `CLK2`, `HIX2` and `PLF2` records. Each `HIX2` entry is `seq, tick, id, prev, sha256`, with `digest = SHA256(seq|tick|id|prev|payload)` and `payload = (A|B) XOR prev`. A and B are 16-byte `PLF2` fragments on two media. The hash stored at offset 6 is the head of the chain. `D` payloads carry indexed chunks of a zlib stream.

Layer 3, the sealed stages. `PLX4` sectors (sequence, part, parts, size, CRC) hold 17 ciphertexts. Stage `n` is XORed with `SHAKE256("BA" || u32be(n) || previous)` and then inflated. `previous` is the dispatch for stage 1, and after that the previous stage's two answers joined by a newline. Stages 1 to 16 have two puzzle records each. Stage 17 is the flag.

## Solution

### 1. Rebuild the archive

Scan for CRC-valid `BSEC` records and walk the metadata tree, accepting only bodies whose SHA-256 matches the reference. For each extent, try every candidate copy of the four present lanes and the parity, XOR to recover the missing lane, and keep the combination that matches the extent digest. Concatenate, truncate to `compressed_length` and inflate. The SHA-256 of the result matches `archive_sha256` from the header.

`python layer1.py FEDRA_Blackout_Logs.img` writes `archive.bin`:

```python
import json, struct, zlib, hashlib, sys, collections
d = open(sys.argv[1], 'rb').read()
a, b = struct.unpack('<II', d[8:16])
h, e = json.JSONDecoder().raw_decode(d[16:].decode('latin1'))
e += 16
cal = h['calibration']
m = dict(map(tuple, cal))
X = m[0]

def tag(l):
    r = X
    for i in range(16):
        if l >> i & 1:
            r ^= m[1 << i] ^ X
    return r
S = collections.defaultdict(list)
p = e
bad = 0
n = 0
gaps = 0
while True:
    q = d.find(b'BSEC', p)
    if q < 0:
        break
    r = d[q:q + 1040]
    if len(r) == 1040 and zlib.crc32(r[:-4]) == struct.unpack('<I', r[-4:])[0]:
        t, g, k, _, sz = struct.unpack('<HHBBH', r[4:12])
        S[t, g].append((k, sz, r[12:-4]))
        n += 1
        gaps += q - p
        p = q + 1040
    else:
        bad += 1
        p = q + 4
        gaps += 4
sha = lambda x: hashlib.sha256(x).hexdigest()

def get(l, g, dg, k):
    for x in S.get((tag(l), g), []):
        if sha(x[2]) == dg:
            return json.loads(x[2].rstrip(b'\x00'))
    print('missing meta', k, l, g, [(x[0], sha(x[2])[:8]) for x in S.get((tag(l), g), [])])
    return []
ext = []
for r in h['root']:
    for c in get(*r, 5):
        for c2 in get(*c, 4):
            ext += get(*c2, 3)
ext.sort(key=lambda x: x['extent'])
import itertools
out = []
cnt = collections.Counter()
for x in ext:
    g = x['generation']
    c = [[y[2] for y in S.get((tag(l), g), []) if y[0] == 1] for l in x['lanes']]
    P = [y[2] for y in S.get((tag(x['parity']), g), []) if y[0] == 2]
    ok = None
    miss = [i for i, v in enumerate(c) if not v]
    cnt[len(miss)] += 1
    for sk in miss if miss else [None, 0, 1, 2, 3, 4]:
        if len(miss) > 1:
            break
        for par in P if sk is not None else [b'']:
            for co in itertools.product(*[[None] if i == sk else c[i] for i in range(5)]):
                co = list(co)
                if sk is not None:
                    v = int.from_bytes(par, 'big')
                    for z in co:
                        if z:
                            v ^= int.from_bytes(z, 'big')
                    co[sk] = v.to_bytes(1024, 'big')
                j = b''.join(co)
                if sha(j) == x['digest']:
                    ok = j
    if ok is None:
        print('fail', x['extent'], miss, len(P))
        ok = bytes(5120)
    out.append(ok)
z = b''.join(out)[:h['compressed_length']]
o = zlib.decompressobj().decompress(z)
print(len(o), sha(o), sha(z), h['archive_sha256'])
open('archive.bin', 'wb').write(o)
```

On a failed CRC the scan moves forward 4 bytes instead of a full record, because the `BSEC` magic also shows up inside damaged regions.

### 2. Recover the dispatch

For each `HIX2` entry, unmask every `PLF2` fragment with both halves of `prev` and test every `A || B` pairing against the digest. Then follow the `prev` links back from the head and inflate the joined `D` chunks.

`python layer2.py archive.bin` writes `dispatch.bin`:

```python
import sys, collections, zlib, struct, hashlib, json
d = open(sys.argv[1], 'rb').read()
sec = [d[i:i + 512] for i in range(0, len(d), 512)]
H = []
F = {0: [], 1: []}
C = []
bad = 0
for i, s in enumerate(sec):
    k = s[:4]
    L = {b'HIX2': 86, b'PLF2': 29, b'CLK2': 17}.get(k)
    if not L:
        continue
    if zlib.crc32(s[:L - 4]) != struct.unpack('>I', s[L - 4:L])[0]:
        bad += 1
        continue
    if k == b'HIX2':
        H.append((*struct.unpack('>HI8s32s32s', s[4:82]), i))
    elif k == b'PLF2':
        F[s[4]].append((struct.unpack('>I', s[5:9])[0], s[9:25], i))
    else:
        C.append(struct.unpack('>BII', s[4:13]))
C.sort()
H.sort(key=lambda h: (h[0], h[1]))
R = []
for q, t, id_, pv, dg, i in H:
    hit = None
    base = hashlib.sha256(struct.pack('>HI', q, t) + id_ + pv)
    p1 = int.from_bytes(pv[:16], 'big')
    p2 = int.from_bytes(pv[16:], 'big')
    A = [(int.from_bytes(f, 'big') ^ p1).to_bytes(16, 'big') for _, f, _ in F[0] + F[1]]
    B = [(int.from_bytes(f, 'big') ^ p2).to_bytes(16, 'big') for _, f, _ in F[0] + F[1]]
    for a in A:
        ha = base.copy()
        ha.update(a)
        for b in B:
            x = ha.copy()
            x.update(b)
            if x.digest() == dg:
                hit = a + b
    R.append((q, pv, dg, hit))
want = d[6:38]
chain = []
by = {r[2]: r for r in R}
while want in by:
    r = by[want]
    chain.append(r)
    want = r[1]
chain.reverse()
D = {r[3][1]: r[3][3:3 + r[3][2]] for r in chain if r[3][:1] == b'D'}
disp = zlib.decompress(b''.join((D[k] for k in sorted(D))))
print(disp)
open('dispatch.bin', 'wb').write(disp)
```

The result is `DISPATCH-6B135D94C2FF86ABE173F6AAD456048318C448D4A7F0D180`.

### 3. Open a stage

`python stage.py archive.bin 1 dispatch.bin s1` opens stage 1, `python stage.py archive.bin 2 a1.txt s2` opens stage 2, and so on. It prints the puzzle text and writes each evidence file to the output directory, prefixed with the record index (0 or 1).

```python
import sys, struct, zlib, hashlib, os, re, json
d = open(sys.argv[1], 'rb').read()
n = int(sys.argv[2])
prev = open(sys.argv[3], 'rb').read()
out = sys.argv[4]
P = {}
for i in range(0, len(d), 512):
    s = d[i:i + 512]
    if s[:4] != b'PLX4':
        continue
    a, b, c, m = struct.unpack('>HHHH', s[4:12])
    if a == n and zlib.crc32(s[:12 + m]) == struct.unpack('>I', s[12 + m:16 + m])[0]:
        P[b] = s[12:12 + m]
x = b''.join((P[b] for b in sorted(P)))
ks = hashlib.shake_256(b'BA' + struct.pack('>I', n) + prev).digest(len(x))
y = zlib.decompressobj().decompress(bytes((a ^ b for a, b in zip(x, ks))))
os.makedirs(out, exist_ok=True)
p = 4 if y[:4] == b'PLR4' else 0
r = 0
while p < len(y):
    try:
        hl, fc = struct.unpack('>II', y[p:p + 8])
        p += 8
        print('HDR', r, fc, y[p:p + hl].decode()[:5000])
        p += hl
    except Exception as e:
        print('raw tail', e, y[p:p + 100])
        break
    for _ in range(fc):
        nl, sz = struct.unpack('>HI', y[p:p + 6])
        p += 6
        nm = y[p:p + nl].decode('latin1')
        p += nl
        b = y[p:p + sz]
        p += sz
        fn = re.sub('[^A-Za-z0-9._-]', '_', nm)
        open(os.path.join(out, f'{r}_{fn}'), 'wb').write(b)
        print('  FILE', nm, sz, b[:300 if sz < 100000 else 120])
    r += 1
```

### 4. Solve the 16 stages

| Stage | Records | Stage | Records |
|---|---|---|---|
| 1 | Carved Record Trail, Last Logbook: Anonymous Media | 9 | Twofold Inventory, Signed Road Register |
| 2 | Red Dispatch: Shared Rig, Archive of Echoes: Broken Directory | 10 | Sable Grammar: Fractured Dialects, Overlapping Export |
| 3 | Matching Vault, Scarred Inscription | 11 | Fragment Pool, Fragmented Seating |
| 4 | Factory Interlock, Drifted Public Clocks | 12 | Anonymous Erasure Rows, Mosaic of Salt: Damaged Tesserae |
| 5 | Reordered Alphabet, Calibration Film | 13 | Drift Register, Redundant Delta Log |
| 6 | Causal Order, Textile Codec | 14 | Circular Bloom: Repeated Islands, Threefold Budget |
| 7 | Transposed Bitplanes, Masked Parity Volume | 15 | Unglossed Register, Stripe Morgue |
| 8 | Trajectory Forge, Erased Stripes | 16 | Affine Transport, Differential Stream |

Each solver writes its two answers to `aN.txt`, the input for the next stage. Four of the sixteen are shown here. The others are listed by record name only.

Stage 5. Reordered Alphabet is base32 with a substituted alphabet: the examples give the mapping, and the CRC32 filters the records. Calibration Film stores nibbles as pixel values with a known shift per row. In both, the answer is bytes 256 to 304 of the recovered file.

```python
import json, base64, zlib, hashlib
sh = lambda b: hashlib.sha256(b).hexdigest()
c = json.load(open('s5/0_card.json'))
m = {}
for e in c['examples']:
    for a, b in zip(base64.b32encode(bytes.fromhex(e['raw'])).decode().rstrip('='), e['encoded']):
        assert m.setdefault(b, a) == a
R = {r['order']: r['content'] for r in json.load(open('s5/0_records.json')) if zlib.crc32(r['content'].encode()) == r['crc32']}
t = ''.join((m[x] for k in sorted(R) for x in R[k]))
t += '=' * (-len(t) % 8)
b = base64.b32decode(t)[:c['size']]
a1 = b[256:304]
c = json.load(open('s5/1_card.json'))
d = open('s5/1_film.ppm', 'rb').read()
px = d[-3600:]
q = {x: e['nibble'] for e in c['calibration'] for x in e['samples']}
n = []
for r in range(3):
    row = [q[px[(r * 400 + x) * 3]] for x in range(400)]
    k = c['row_left_shifts'][r]
    n += row[-k:] + row[:-k]
b = bytes((n[i] << 4 | n[i + 1] for i in range(0, 1200, 2)))[:c['size']]
a2 = b[256:304]
open('a5.txt', 'wb').write(a1 + b'\n' + a2)
```

Stage 7. Transposed Bitplanes holds eight run-length encoded bitplanes whose order and polarity come from sample pairs. Masked Parity Volume permutes and inverts seven lanes. A majority vote over the probes recovers the permutation, and XOR parity fills in the erased lane.

```python
import json, hashlib, struct, glob, collections, itertools
sh = lambda b: hashlib.sha256(b).hexdigest()
c = json.load(open('s7/0_card.json'))
P = []
for i in range(8):
    d = open(f's7/0_planes_{i}.rle', 'rb').read()
    o = []
    for j in range(0, len(d), 5):
        b, n = struct.unpack('<BI', d[j:j + 5])
        assert n < 100000.0
        o += [b] * n
    P.append(o)
n = c['size']
T = [max(((sum((b >> j & 1 == a >> i & 1 ^ s for a, b in c['samples'])), i, s) for i in range(8) for s in (0, 1))) for j in range(8)]
a1 = None
for rev in (0, 1):
    out = bytes((sum(((P[7 - j if rev else j][k] ^ T[j][2]) << T[j][1] for j in range(8))) for k in range(len(P[0]))))
    if sh(out[:n]) == c['archive_sha256']:
        a1 = out[256:304]
o = json.load(open('s7/1_observations.json'))
pr = o['probes']
M = []
for j in range(7):
    M.append(max(((lambda q: (q[1], i, q[0]))(collections.Counter((a[i] ^ b[j] for a, b in pr)).most_common(1)[0]) for i in range(7))))
a2 = b''
for r in o['target']:
    v = [None] * 7
    for j in range(7):
        if r[j] is not None:
            v[M[j][1]] = r[j] ^ M[j][2]
    k = v.index(None)
    x = 0
    for y in v:
        x ^= y or 0
    v[k] = x
    a2 += bytes(v[:6])
open('a7.txt', 'wb').write(a1 + b'\n' + a2)
```

Stage 13. Drift Register fits `raw = g*t + b + t//k` for each device while allowing a fixed number of bad calibration rows, then sorts events by true time. Redundant Delta Log undoes an XOR delta chain, choosing among conflicting copies with CRC32.

```python
import json, hashlib, itertools, collections, zlib
o = json.load(open('s13/0_clock-register.json'))
Cc = collections.defaultdict(list)
for c in o['calibration']:
    Cc[c['device']].append((c['reference'], c['raw']))
P = {}
for d, v in sorted(Cc.items()):
    r = []
    for g in o['gain_options']:
        for k in range(6, 11):
            c = collections.Counter((y - g * t - t // k for t, y in v))
            for b, n in c.items():
                if -800 <= b <= 800:
                    r.append((n, g, b, k))
    r.sort(reverse=True)
    assert r[0][0] == len(v) - o['bad_per_device'] and r[1][0] < r[0][0]
    P[d] = r[0][1:]
ev = []
for e in o['events']:
    g, b, k = P[e['device']]
    t0 = (e['raw'] - b) * k // (g * k + 1)
    c = [t for t in range(t0 - 5, t0 + 6) if g * t + b + t // k == e['raw']]
    assert len(c) == 1, (e, c)
    ev.append((c[0], e['id']))
assert len({t for t, _ in ev}) == len(ev)
a1 = ','.join((i for _, i in sorted(ev))) + '|' + ';'.join((f'{d}:{g},{b},{k}' for d, (g, b, k) in sorted(P.items())))
q = json.load(open('s13/1_observations.json'))
G = collections.defaultdict(list)
for s, k, p, b, c in q['rows']:
    G[s, k, p, c].append(b)
a2 = ''
for (s, k, p, c), L in sorted(G.items()):
    f = set()
    for z in itertools.product(*[set(x) for x in zip(*L)]):
        r = p
        t = []
        for x in z:
            r ^= x ^ k
            t.append(r)
        if zlib.crc32(bytes(t)) == c and min(t) > 32 and (max(t) < 127):
            f.add(bytes(t).decode())
    a2 += f.pop()
open('a13.txt', 'w', newline='').write(a1 + '\n' + a2)
```

Stage 16. Affine Transport is a feedback cipher with an affine byte map mod 256. Differential Stream is a set of XOR-chained blocks in which each block's CRC32 is the next block's parent ID.

```python
import json, glob, struct, zlib, hashlib
sh = lambda b: hashlib.sha256(b).hexdigest()
c = json.load(open('s16/0_card.json'))
d = open('s16/0_capture.bin', 'rb').read()
n, m, b = max(((sum(((m * x + b) % 256 == y for x, y in c['calibration'])), m, b) for m in range(1, 256, 2) for b in range(256)))
v = pow(m, -1, 256)
p = c['initial_feedback']
o = bytearray()
for x in d:
    o.append((x - b) * v % 256 ^ p)
    p = x
a1 = bytes(o[256:304])
c = json.load(open('s16/1_card.json'))
F = {}
for f in glob.glob('s16/1_blocks*'):
    d = open(f, 'rb').read()
    s, par, L, crc = struct.unpack('>HIHI', d[:12])
    for q in (d[12:],):
        if len(q) != L:
            continue
        k = (par ^ s * 41) & 255
        p = 0
        o = bytearray()
        for x in q:
            p ^= x ^ k
            o.append(p)
        if zlib.crc32(o) == crc:
            F[s, par] = (crc, bytes(o))
s = 0
par = 0
out = b''
while (s, par) in F:
    crc, o = F[s, par]
    out += o
    s += 1
    par = crc
a2 = out[256:304]
open('a16.txt', 'wb').write(a1 + b'\n' + a2)
```

### 5. Read the flag

`python stage.py archive.bin 17 a16.txt s17` decrypts stage 17, which is the flag in plain UTF-8. It is not a puzzle record, so print `y` directly instead of running the record parser on it.

## Flag

`BYPASS_CTF{7h3_c17y_n3v3r_w0k3}`

## Notes

- Every layer has its own integrity check (metadata body hashes, extent digests, `archive_sha256`, `HIX2` digests), and a wrong stage answer fails to inflate.
- Stale generations and duplicate `BSEC` copies pass the CRC check, so CRC alone is not enough to pick a record. Only the hashes settle it.
