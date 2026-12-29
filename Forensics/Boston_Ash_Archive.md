# Boston Ash Archive

Forensics | 150 points

## Challenge

A fire destroyed a FEDRA administrative wing in Boston, leaving behind a storage archive that appeared beyond recovery. Its remaining data contains damaged fragments, competing revisions and references to records that no longer seem to exist. Someone preserved a final account of the incident before the building burned, and the surviving pieces may be enough to reconstruct that account.

Handout: Boston_Ash_Archive.sqlite

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `Boston_Ash_Archive.sqlite` | Handout. A SQLite database with 2,520 raw sectors, probe tables and one `sealed_evidence` row |

## Analysis

The handout is a volume inside a volume inside a volume, each damaged in a different way. The `volume` table in the outer database documents the first layer:

- Data is split into 234 stripes. Eight logical lanes of 128 bytes are treated as a polynomial over GF(256) (0x11b) and evaluated at 12 stations, three of which are missing from each stripe.
- Each stripe's address is hidden behind `tag = a*logical + b mod 65521`.
- Every 8-byte word is permuted and masked before storage.
- Some sectors exist in several copies that all pass CRC32. Only the SHA-256 per stripe says which copy is real.

The probe tables that calibrate all this contain false rows too, so every parameter has to be recovered by majority vote. In short, a valid CRC proves nothing here. The SHA-256 values are the ones to trust.

## Solution

Each step below writes a file that the next one reads.

### 1. Outer volume

1. Take every pair of address probes, solve for `(a, b)` and keep the most common pair.
2. For each station, try all 255 nonzero evaluation points and keep the one that matches the most field probes.
3. Vote on the bus permutation and mask, then undo them on each sector.
4. For each stripe, choose eight stations, invert the Vandermonde matrix and try the alternative sector copies until the SHA-256 matches `stripe_hash`.
5. Sort by logical stripe, cut to `compressed_bytes` and inflate. The result is `inner1.db`.

```python
import sqlite3, zlib, hashlib, json, itertools, collections
c = sqlite3.connect('file:Boston_Ash_Archive.sqlite?mode=ro&immutable=1', uri=True)
V = json.loads(c.execute('select value from volume').fetchone()[0])
M = 65521
P = c.execute('select logical,tag from address_probe').fetchall()
C = collections.Counter()
for (l, t), (m, u) in itertools.combinations(P, 2):
    a = (t - u) * pow(l - m, -1, M) % M
    C[a, (t - a * l) % M] += 1
(a, b), n = C.most_common(1)[0]
print('address', a, b, sum(((a * l + b) % M == t for l, t in P)), '/', len(P))
E = [0] * 512
L = [0] * 256
x = 1
for i in range(255):
    E[i] = E[i + 255] = x
    L[x] = i
    x ^= x << 1 ^ (0x11b if x & 128 else 0)
    x &= 255
mul = lambda p, q: E[L[p] + L[q]] if p and q else 0

def pw(x, j):
    return E[L[x] * j % 255]

fp = collections.defaultdict(list)
for s, j, v in c.execute('select * from field_probe'):
    fp[s].append((j, v))
X = {}
for s, q in fp.items():
    r = sorted(((sum((pw(x, j) == v for j, v in q)), x) for x in range(1, 256)), reverse=True)
    X[s] = r[0][1]
    print('st', s, r[:2])
bp = c.execute('select logical,physical from bus_probe').fetchall()
perm = []
mask = []
for i in range(8):
    k = collections.Counter(((p, l[p] ^ h[i] ^ i) for l, h in bp for p in range(8))).most_common(2)
    print('bus', i, k)
    perm.append(k[0][0][0])
    mask.append(k[0][0][1])

def dec(t, s, B):
    o = bytearray(128)
    for w in range(0, 128, 8):
        for i in range(8):
            o[w + perm[i]] = B[w + i] ^ mask[i] ^ t * 17 + s * 11 + w + i & 255
    return bytes(o)

def inv(xs):
    A = [[pw(x, j) for j in range(8)] + [int(i == k) for k in range(8)] for i, x in enumerate(xs)]
    for i in range(8):
        p = next((r for r in range(i, 8) if A[r][i]))
        A[i], A[p] = (A[p], A[i])
        q = E[255 - L[A[i][i]]]
        A[i] = [mul(q, v) for v in A[i]]
        for r in range(8):
            if r != i and A[r][i]:
                f = A[r][i]
                A[r] = [v ^ mul(f, w) for v, w in zip(A[r], A[i])]
    return [r[8:] for r in A]

T = [bytes((mul(k, v) for v in range(256))) for k in range(256)]
sec = collections.defaultdict(lambda: collections.defaultdict(set))
bad = 0
for t, s, _, B, k in c.execute('select * from sectors'):
    if zlib.crc32(B) == k:
        sec[t][s].add(dec(t, s, B))
    else:
        bad += 1
print('crc bad', bad)
H = dict(c.execute('select * from stripe_hash'))
ai = pow(a, -1, M)
out = {}
fail = []
IC = {}
for t, h in H.items():
    S = sec[t]
    found = None
    n = 0
    for ss in itertools.combinations(sorted(S), 8):
        I = IC.setdefault(ss, None) or inv([X[s] for s in ss])
        IC[ss] = I
        for ch in itertools.product(*(sorted(S[s]) for s in ss)):
            n += 1
            D = b''
            for row in I:
                z = 0
                for f, y in zip(row, ch):
                    z ^= int.from_bytes(y.translate(T[f]), 'big')
                D += z.to_bytes(128, 'big')
            if hashlib.sha256(D).digest() == h:
                found = D
                break
        if found:
            break
    l = (t - b) * ai % M
    if found:
        out[l] = found
    else:
        fail.append((l, {s: len(v) for s, v in S.items()}))
print('ok', len(out), 'fail', fail[:5], len(fail))
ks = sorted(out)
print(ks[0], ks[-1])
z = b''.join((out[k] for k in ks))[:V['compressed_bytes']]
d = zlib.decompress(z)
print(len(d), hashlib.sha256(d).hexdigest() == V['inner_sha256'], hashlib.sha256(z).hexdigest() == V['inner_sha256'])
open('inner1.db', 'wb').write(d)
```

### 2. Page journal

The second database has 580 journal rows for 116 pages. Revision 0 is a full page, and later revisions are XOR deltas against a parent digest. The script drops rows with a bad CRC, replays each delta whose parent is known, and keeps the page whose digest is listed in `page_map`. Page numbers use another affine map mod 65521. The joined pages inflate to a third database, `inner2.bin`.

```python
import sqlite3, zlib, hashlib, json, itertools, collections
c = sqlite3.connect('file:inner1.db?mode=ro&immutable=1', uri=True)
V = json.loads(c.execute('select value from configuration').fetchone()[0])
M = 65521
P = c.execute('select logical,physical from calibration').fetchall()
C = collections.Counter()
for (l, t), (m, u) in itertools.combinations(P, 2):
    if l != m:
        a = (t - u) * pow(l - m, -1, M) % M
        C[a, (t - a * l) % M] += 1
(a, b), _ = C.most_common(1)[0]
print(a, b, sum(((a * l + b) % M == t for l, t in P)), len(P))
h = lambda d: hashlib.sha256(d).digest()[:12]
J = collections.defaultdict(list)
bad = 0
for p, r, pa, re, pl, k in c.execute('select * from journal order by revision'):
    if zlib.crc32(pl) == k:
        J[p].append((r, pa, re, pl))
    else:
        bad += 1
print('crc bad', bad)
out = {}
miss = []
for p, e in c.execute('select * from page_map'):
    G = {}
    for r, pa, re, pl in J[p]:
        d = pl if r == 0 else bytes((x ^ y for x, y in zip(pl, G[pa]))) if pa in G else None
        if d and h(d) == re:
            G[re] = d
    l = (p - b) * pow(a, -1, M) % M
    if e in G:
        out[l] = G[e]
    else:
        miss.append(l)
print(len(out), miss, min(out), max(out))
z = b''.join((out[k] for k in sorted(out)))[:V['length']]
print('sha z', hashlib.sha256(z).hexdigest() == V['volume_sha256'])
d = zlib.decompress(z)
print(len(d), d[:16], 'sha d', hashlib.sha256(d).hexdigest() == V['volume_sha256'])
open('inner2.bin', 'wb').write(d)
```

### 3. The 32 blocks

The third database has a catalog of 32 blocks stored as 1,593 fragments. Every block uses its own encoding. Among them are mixed zlib/bz2/lzma, double-erasure stripes, a Burrows-Wheeler transform, corrected nibbles, a torn Merkle tree, bit-stuffed transitions, canonical Huffman and move-to-front. Each encoding needs its own decoder.

Each decoded block starts with `RBL7`, ends with a CRC32 and carries a sequence number, the ID of the next block and a share. Following the IDs visits all 32. XORing the shares gives a 64-character token.

This is the block loop with three of the 32 decoders: Burrows-Wheeler, torn Merkle tree and move-to-front. The others are not covered here. `FN` has to list one decoder per catalog row, in catalog order:

```python
import sqlite3, json, zlib, hashlib, collections, itertools
db = sqlite3.connect('file:inner2.bin?mode=ro&immutable=1', uri=True)
crc = zlib.crc32
sha = lambda b: hashlib.sha256(b).digest()
xor = lambda a, b: bytes(p ^ q for p, q in zip(a, b))
good = lambda b: len(b) >= 192 and b[:4] == b'RBL7' and crc(b[:188]) == int.from_bytes(b[188:192], 'big')

def slots(F):
    D = collections.defaultdict(dict)
    for s, p, b, a in F:
        D[s][p] = b
    return [D[k] for k in sorted(D)]

def bwt(F, d):
    o = b''
    for s, p, b, a in F:
        se, pr, l = (b[0], b[1], b[2:])
        T = sorted(range(len(l)), key=lambda i: (l[i], i))
        i = pr
        r = b''
        for _ in l:
            i = T[i]
            r += l[i:i + 1]
        assert r[-1] == se, 'bwt'
        o += r[:-1]
    return o

def merkle(F, d):
    for ch in itertools.product(*(list(S.values()) for S in slots(F))):
        l = [sha(b) for b in ch]
        while len(l) > 1:
            if len(l) & 1:
                l.append(l[-1])
            l = [sha(a + b) for a, b in zip(l[::2], l[1::2])]
        if l[0].hex() == d['root']:
            return b''.join(ch)

def mtf(F, d):
    T = [0] * 256
    for s, i in d['reset_probes']:
        T[i] = s
    o = []
    for i in b''.join((f[2] for f in F)):
        v = T.pop(i)
        T.insert(0, v)
        o.append(v)
    return bytes(o)

FN = [...]  # one decoder per catalog row
B = {}
for f, (oid, lab, card) in zip(FN, db.execute('select * from catalog order by rowid').fetchall()):
    F = db.execute('select slot,part,body,aux,crc from fragments where oid=? order by slot,part', (oid,)).fetchall()
    o = f([r[:4] for r in F], json.loads(card))
    assert o and good(o), lab
    B[oid] = o[:192]
o = '143ddd400d8d4d44a65cf0b6'
sh = []
n = 0
while o != '0' * 24:
    b = B[o]
    assert int.from_bytes(b[4:6], 'big') == n
    sh.append(b[19:19 + b[18]])
    o = b[6:18].hex()
    n += 1
print(n, 'chain', {len(s) for s in sh})
r = bytes(len(sh[0]))
for s in sh:
    r = xor(r, s)
open('dispatch.bin', 'wb').write(r)
```

### 4. Sealed evidence

This goes back to the row in the original file. The key is the SHA-256 of the token, and the stream is HMAC-SHA256 over nonce and counter:

```python
import sqlite3, json, hashlib, hmac, zlib
j, d = sqlite3.connect('file:Boston_Ash_Archive.sqlite?mode=ro&immutable=1', uri=True).execute('select * from sealed_evidence').fetchone()
j = json.loads(j)
k = hashlib.sha256(open('dispatch.bin', 'rb').read()).digest()
n = bytes.fromhex(j['nonce'])
s = b''.join((hmac.new(k, n + i.to_bytes(4, 'big'), 'sha256').digest() for i in range(len(d) // 32 + 1)))
o = zlib.decompress(bytes((a ^ b for a, b in zip(d, s))))
print(len(o), hashlib.sha256(o).hexdigest() == j['sha256'])
open('evidence.db', 'wb').write(o)
```

After XOR and inflate, this gives `evidence.db`.

### 5. Record chain

The evidence journal is followed from its trusted terminal digest back to the all-zero parent. The payloads spell a `DISPATCH-...` string, which is the key for record 1. From there:

```text
plain_n = inflate(cipher_n XOR SHAKE256("BI" || u32be(n) || previous answers))
```

Records 1 to 19 hold two puzzles each, and the two answers joined by a line feed unlock the next record. The record parser, the journal walk and the driver, which looks up solvers by title in `S`:

```python
import sqlite3, json, hashlib, zlib, collections, itertools
c = sqlite3.connect('file:evidence.db?mode=ro&immutable=1', uri=True)
V = json.loads(c.execute('select value from configuration').fetchone()[0])
A = collections.defaultdict(dict)
for s, p, t, b, k in c.execute('select * from archive'):
    if zlib.crc32(b) == k:
        A[s][p] = b

def rec(s, prev):
    d = b''.join((A[s][p] for p in sorted(A[s])))
    return zlib.decompress(bytes((a ^ b for a, b in zip(d, hashlib.shake_256(V['domain'].encode() + s.to_bytes(4, 'big') + prev).digest(len(d))))))

def chain():
    J = {r[3]: r for r in c.execute('select * from journal')}
    t = V['terminal']
    o = []
    while set(t) != {'0'}:
        r = J[t]
        assert zlib.crc32(r[4]) == r[5] and hashlib.sha256(r[0].to_bytes(2, 'big') + r[1].to_bytes(2, 'big') + bytes.fromhex(r[2]) + r[4]).hexdigest()[:32] == t
        o.append((r[0], r[1], r[4], r[6]))
        t = r[2]
    return o[::-1]

def parse(r):
    I = lambda i, n: int.from_bytes(r[i:i + n], 'big')
    assert r[:4] == b'PLR4'
    i = 4
    out = []
    while i < len(r):
        if r[i:i + 4] == b'PLR4':
            i += 4
        h, n = (I(i, 4), I(i + 4, 4))
        i += 8
        H = json.loads(r[i:i + h])
        i += h
        fs = {}
        for _ in range(n):
            a, z = (I(i, 2), I(i + 2, 4))
            i += 6
            m = r[i:i + a].decode()
            i += a
            fs[m] = r[i:i + z]
            i += z
        out.append((H, fs))
    return out

Cn = collections.Counter
S = {}
def J(fs, n=None):
    return json.loads(fs[n] if n else next(iter(fs.values())))

def le(b):
    return int.from_bytes(b, 'little')

def phase(fs):
    d = J(fs)
    p = d['modulus']
    ph = {d['anchor'][0]: d['anchor'][1]}
    nb = collections.defaultdict(list)
    for r in d['readings']:
        nb[r['b']].append((r['a'], r['delta']))
        nb[r['a']].append((r['b'], -r['delta']))
    a = d['anchor'][0]
    for n in d['nodes']:
        if n != a:
            D = dict(nb[a])
            ph[n] = Cn([(ph[a] - D[m] + x) % p for m, x in nb[n] if m != a]).most_common(1)[0][0]
    for _ in range(20):
        for n in d['nodes']:
            if n != a:
                ph[n] = Cn(((ph[m] + x) % p for m, x in nb[n])).most_common(1)[0][0]
    bad = sorted((r['id'] for r in d['readings'] if (ph[r['b']] - ph[r['a']] - r['delta']) % p))
    print('phase faults', len(bad), d.get('faults'))
    assert len(bad) == d['faults']
    return ','.join((str(ph[n]) for n in d['nodes'])) + '|' + ','.join(bad)

S['Phase Mesh'] = phase

def pool(fs):
    d = J(fs)
    G = collections.defaultdict(lambda: collections.defaultdict(set))
    K = {}
    for h in d['pages']:
        b = bytes.fromhex(h)
        if zlib.crc32(b[:-4]) == le(b[-4:]):
            G[le(b[:4]), b[5]][b[4]].add(b[6:-4])
    F = {}
    for (i, n), g in G.items():
        if len(g) < n:
            continue
        for c in itertools.product(*(g[k] for k in range(n))):
            f = b''.join(c)
            if len(f) == 38 and zlib.crc32(f[:-4]) == le(f[-4:]) and (hashlib.blake2s(f[:22], digest_size=12).digest() == f[22:34]):
                F[f[22:34]] = f
    t = bytes.fromhex(d['terminal'])
    o = []
    while any(t):
        f = F[t]
        o.append(f[14:22])
        t = f[2:14]
    return b''.join(o[::-1]).decode()

S['Fragment Pool'] = pool

def main():
    prev = b''.join(x[2] for x in chain())
    for s in range(1, V['count'] + 1):
        raw = rec(s, prev)
        if raw[:4] != b'PLR4':
            print(raw.decode())
            return
        prev = '\n'.join(S[H['record']](fs) for H, fs in parse(raw)).encode()
```

The two solvers above are Phase Mesh, a majority vote over two-hop paths, and Fragment Pool, a hash-linked list rebuilt from pages. The remaining puzzles are listed by title only: Causal Order, Twofold Inventory, Scarred Inscription, Lane Permutation, Perspective Survey, Unglossed Register, Red Dispatch: Shared Rig, Trellis Echo, Fragmented Seating, Hidden Dendrite, Affine Transport, Composite Register, Sheared Codebook, Binary Lattice, Archive of Echoes: Broken Directory, Factory Interlock, Directory Rollback, Redundant Delta Log, Circular Bloom: Repeated Islands, Sequence Alignment, Drifted Public Clocks, Residue Chronicle, Differential Stream, Adjacent Powers, Numbered Shares, Sable Grammar: Fractured Dialects, Carved Record Trail, Anonymous Erasure Rows, Masked Parity Volume, Drift Register, Rational Refraction, Sealed Cargo, Unwritten Parities, Textile Codec, Fractional Press, Stripe Morgue

Record 20 has no puzzle, only the flag.

## Flag

`BYPASS_CTF{c1nd3r5_c4nn07_8ury_7ru7h}`

## Verification and dead ends

Verified by hashes in the challenge data:

- The outer volume matches `inner_sha256`, and the page journal matches `volume_sha256`.
- All 32 blocks pass their CRC32, and their next-ID chain covers all of them.
- The unsealed evidence matches its SHA-256.
- Each chain record inflates only with the right answers to the one before it. Where a puzzle has an `answer_sha256`, the solver checks that as well.

The decoys were the CRC-valid alternative sectors, false probe rows and competing page revisions.
