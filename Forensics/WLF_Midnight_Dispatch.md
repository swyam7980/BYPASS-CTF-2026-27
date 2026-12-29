# WLF Midnight Dispatch

Forensics, 150 points

## Challenge

> A WLF field recorder recovered from an abandoned Seattle outpost captured the final exchange between two isolated stations. The transmissions arrived in fragments, and the record contains traces of earlier exchanges mixed with the last conversation. Everything stopped shortly after midnight. The surviving capture may reveal what the stations were trying to communicate before contact was lost.

Handout: `WLF_Midnight_Dispatch.pcap`. No remote target.

## Analysis

The handout is an IPv4/UDP capture full of IP fragments, with a second capture hidden inside it.

Outer capture. After fragment reassembly, one UDP datagram starts with `SRCTRL` and holds the control JSON. It says:

- There are seven logical streams (from `192.0.2.20` to `.26`, all to `198.51.100.10:43119`), each with a `first_seq`, an accepted `epoch`, a length and a SHA-256.
- The app frame is `SR9 | stream:u8 | seq:u16be | epoch:u8 | len:u16be | body | crc32be`.
- Datagrams with the wrong epoch or a bad CRC are not part of the final stream. These are the "traces of earlier exchanges".
- The sequence wraps at 65536, and `index = (seq - first_seq) mod 65536`.
- Each body is XORed with an 8-byte mask starting at `index mod 8`. Calibration pairs (plain and masked) give the mask.
- The seven streams are interleaved byte by byte and inflated with zlib.

The inflated archive (536,835 bytes) is another pcap.

Inner capture. Reassembly gives 659 `LDA3` datagrams, 8 `LDP3` datagrams, one `LDC3` control datagram and 35 `FILL` chaff packets. `LDP3` and `LDA3` parts are `magic | stream:u16 | part:u16 | total:u16 | len:u16 | data | crc32`.

- The `LDP3` parts make up the compressed anchor dispatch. Some parts come in more than one CRC-valid version. The `LDC3` control JSON gives the right digest: `anchor_sha256` = `020aa81df45d267af1e5b657e7082d3c73ead168487b02908f1c5c1b419aee5d`.
- The `LDA3` streams are 18 rounds of ciphertext. Round `n` is XORed with `SHAKE256("SR" || u32be(n) || previous)` and inflated. `previous` is the anchor for round 1, and after that the LF-joined answers of the previous round. Rounds 1 to 17 hold two puzzle records each. Round 18 is the flag.

## Solution

### 1. Reassemble the IP fragments

Group fragments by source, destination, protocol and IP ID, place them by offset (in 8-byte units), and check the UDP length and checksum. The same script is used on both captures.

`python reassemble.py WLF_Midnight_Dispatch.pcap outer.pkl`

```python
import sys, struct, collections, pickle

def load(p):
    b = open(p, 'rb').read()
    m = b[:4]
    e = '<' if m[0] in (212, 77) else '>'
    link = struct.unpack(e + 'I', b[20:24])[0]
    o = 24
    out = []
    while o + 16 <= len(b):
        s, u, c, l = struct.unpack(e + '4I', b[o:o + 16])
        out.append((s, u, b[o + 16:o + 16 + c], l))
        o += 16 + c
    return (link, out)
_, P = load(sys.argv[1])
G = collections.defaultdict(list)
for s, u, d, l in P:
    ip = d[14:]
    tl = struct.unpack('>H', ip[2:4])[0]
    i, f = struct.unpack('>HH', ip[4:8])
    G[ip[12:16], ip[16:20], ip[9], i].append((u, (f & 8191) * 8, f >> 13, ip[20:tl], ip[8]))
dg = []
amb = 0
bad = 0
for k, g in G.items():
    m = {}
    for u, o, f, p, t in g:
        if o in m and m[o] != p:
            amb += 1
        m.setdefault(o, p)
    b = b''.join((m[o] for o in sorted(m)))
    sp, dp, L, ck = struct.unpack('>4H', b[:8])
    if L != len(b):
        bad += 1
    ps = k[0] + k[1] + b'\x00\x11' + b[4:6] + b + (b'\x00' if len(b) & 1 else b'')
    c = sum(struct.unpack('>%dH' % (len(ps) // 2), ps))
    while c >> 16:
        c = (c & 65535) + (c >> 16)
    dg.append((min((x[0] for x in g)), k[0][3], k[3], sp, dp, b[8:], c == 65535, ck))
pickle.dump(dg, open(sys.argv[2], 'wb'))
```

### 2. Rebuild the outer streams

Take each stream's mask from its calibration pairs. Keep only frames with a valid CRC, the accepted epoch, the right length and the right source, then unmask them, order them by logical index and check the stream's SHA-256. Interleave, inflate and check `archive_sha256`.

```python
import sys, struct, collections, pickle, json, zlib, hashlib
dg = pickle.load(open('outer.pkl', 'rb'))
C = json.loads(next((x[5] for x in dg if x[5][:6] == b'SRCTRL')).split(b'\x00', 1)[1])
R = []
st = collections.Counter()
for fl in C['flows']:
    M = collections.Counter((bytes((a ^ b for a, b in zip(bytes.fromhex(p), bytes.fromhex(q)))) for p, q in fl['calibration']))
    m = M.most_common(1)[0][0]
    ch = collections.defaultdict(set)
    for x in dg:
        b = x[5]
        if b[:3] != b'SR9' or b[3] != fl['stream']:
            continue
        q, e, L = struct.unpack('>HBH', b[4:9])
        crc = zlib.crc32(b[:-4]) == struct.unpack('>I', b[-4:])[0]
        ok = (crc, e == fl['epoch'], L == len(b) - 13, x[1] == 20 + fl['stream'])
        st[ok] += 1
        if all(ok):
            i = (q - fl['first_seq']) % 65536
            ch[i].add(bytes((c ^ m[(i + j) % 8] for j, c in enumerate(b[9:-4]))))
    s = b''.join((sorted(ch[i])[0] for i in sorted(ch)))
    s0 = s[:fl['length']]
    print(len(ch), max(ch), [i for i in ch if len(ch[i]) > 1], len(s), fl['length'], hashlib.sha256(s).hexdigest() == fl['sha256'])
    R.append(s)
o = bytearray()
for i in range(max(map(len, R))):
    for r in R:
        if i < len(r):
            o.append(r[i])
a = zlib.decompress(bytes(o))
print('archive', len(a), hashlib.sha256(a).hexdigest() == C['archive_sha256'], hashlib.sha256(o).hexdigest() == C['archive_sha256'])
open('archive.bin', 'wb').write(a)
```

### 3. Extract the inner parts and the anchor

Run `python reassemble.py archive.bin inner.pkl`, then join the CRC-valid parts of each stream into `LDA3_N.bin`:

```python
import sys, struct, collections, pickle, json, zlib, hashlib
dg = pickle.load(open('inner.pkl', 'rb'))
A = collections.defaultdict(dict)
T = {}
for x in sorted(dg):
    b = x[5]
    m = b[:4]
    if m in (b'LDP3', b'LDA3'):
        s, p, t, L = struct.unpack('>4H', b[4:12])
        ok = zlib.crc32(b[:-4]) == struct.unpack('>I', b[-4:])[0]
        if not ok or L != len(b) - 16:
            print('bad', m, s, p, t, L, ok)
            continue
        if p in A[m, s] and A[m, s][p] != b[12:-4]:
            print('conflict', m, s, p)
        A[m, s][p] = b[12:-4]
        T[m, s] = t
for k in sorted(A):
    v = b''.join((A[k][i] for i in sorted(A[k])))
    a, b_ = (min(A[k]), max(A[k]))
    open(f'{k[0].decode()}_{k[1]}.bin', 'wb').write(v)
```

For the anchor, try every combination of the alternative `LDP3` parts, keep the one that matches the digest, and inflate it. The plaintext opens round 1:

```python
import sys, struct, collections, pickle, json, zlib, hashlib, itertools
dg = pickle.load(open('inner.pkl', 'rb'))
A = collections.defaultdict(set)
for x in dg:
    b = x[5]
    if b[:4] == b'LDP3' and zlib.crc32(b[:-4]) == struct.unpack('>I', b[-4:])[0]:
        A[struct.unpack('>H', b[6:8])[0]].add(b[12:-4])
for c in itertools.product(*[sorted(A[i]) for i in sorted(A)]):
    v = b''.join(c)
    if hashlib.sha256(v).hexdigest().startswith('020aa81df45d267a'):
        t = zlib.decompress(v)
        print('ANCHOR', t)
        break

def dec(n, prev):
    c = open(f'LDA3_{n}.bin', 'rb').read()
    k = hashlib.shake_256(b'SR' + struct.pack('>I', n) + prev).digest(len(c))
    z = zlib.decompress(bytes((a ^ b for a, b in zip(c, k))))
    return z
z = dec(1, t)
open('round1.bin', 'wb').write(z)
```

### 4. Round framework

Save this as `ch.py`. `recs` parses a round, `chk` compares an answer with its stored hash, and `nxt` uses the two answers to decrypt and print the next round.

```python
import sys, struct, json, zlib, hashlib, os

def recs(n):
    z = open(f'round{n}.bin', 'rb').read()
    o = 4
    r = []
    while o < len(z):
        L = struct.unpack('<I', z[o:o + 4])[0]
        r.append(json.loads(z[o + 4:o + 4 + L]))
        o += 4 + L
    return r

def obs(r):
    return [x.get('json', x) for x in r['observations']]

def chk(o, a):
    h = o.get('answer_sha256') if isinstance(o, dict) else None
    print('ANS', a[:200], 'sha:', None if h is None else hashlib.sha256(a.encode()).hexdigest() == h)

def nxt(n, answers):
    json.dump(answers, open(f'ans{n}.json', 'w'))
    c = open(f'LDA3_{n + 1}.bin', 'rb').read()
    k = hashlib.shake_256(b'SR' + struct.pack('>I', n + 1) + '\n'.join(answers).encode()).digest(len(c))
    p = bytes((a ^ b for a, b in zip(c, k)))
    try:
        z = zlib.decompress(p)
    except Exception as e:
        print('FAIL', e, p[:20])
        return
    open(f'round{n + 1}.bin', 'wb').write(z)
    print('OK round', n + 1, len(z), z[:4])
    if z[:4] == b'LNP3':
        show(n + 1)
    else:
        print(z)

def show(n, m=1100):
    for r in recs(n):
        print('=====', r['record'], [k for k in r if k not in ('record', 'specification', 'observations')])
        print(len(r['observations']), 'obs')
        for x in [y for y in r['observations'] if 'json' in y] + [y for y in r['observations'] if 'json' not in y][:4]:
            s = json.dumps(x)
            print('  *', x.get('name'), list(x), {k: (type(v).__name__, len(v) if hasattr(v, '__len__') else v) for k, v in x['json'].items()} if isinstance(x.get('json'), dict) else '', len(s))
```

### 5. Solve rounds 1 to 17

| Round | Records | Round | Records |
|---|---|---|---|
| 1 | Drift Register, Numbered Shares | 10 | Resonance Kernel, Broken Telegraph: Lost Codebook |
| 2 | Trellis Echo, Differential Stream | 11 | Postfix Scriptorium, Adjacent Powers |
| 3 | Latent Channel, Redundant Delta Log | 12 | Sheared Codebook, Fragment Pool |
| 4 | Circular Multiplication, Phantom Choir: Detuned Pilot | 13 | Transposed Bitplanes, Parity Cathedral: Twin Choirs |
| 5 | Last Logbook: Anonymous Media, Anonymous Erasure Rows | 14 | Carved Record Trail, Affine Transport |
| 6 | Spectrum Card, Lane Permutation | 15 | Binary Lattice, Stripe Morgue |
| 7 | Erased Stripes, Archive of Echoes: Broken Directory | 16 | Overlapping Export, Drifted Public Clocks |
| 8 | Eight-Lane Stegogram, Sequence Alignment | 17 | Causal Order, Feedback Alphabet |
| 9 | Textile Codec, Residue Chronicle | | |

Three of the round solvers are shown here. The others are listed by record name only.

Round 2. Trellis Echo is a rate-1/3 convolutional code with unknown generator masks: fit the masks on the training data, then run Viterbi. Differential Stream is a set of XOR-chained blocks filtered by CRC32.

```python
from ch import *
import base64
a, b = recs(2)
enc = obs(a)[0]['encoded']
tr = obs(a)[1]['training']
par = lambda v: bin(v).count('1') & 1
M = []
for c in range(3):
    s = []
    for m in range(1, 32):
        e = n = 0
        for t in tr:
            h = 0
            for i, ch in enumerate(t['input']):
                x = h << 1 | int(ch)
                h = x & 15
                e += par(x & m) ^ int(t['output'][3 * i + c])
                n += 1
        s += [(e, m, 0), (n - e, m, 1)]
    s.sort()
    M.append(s[0][1:])
V = {0: (0, '')}
for i in range(len(enc) // 3):
    N = {}
    for h, (k, p) in V.items():
        for q in (0, 1):
            x = h << 1 | q
            z = k + sum((par(x & m) ^ y ^ int(enc[3 * i + c]) for c, (m, y) in enumerate(M)))
            g = x & 15
            if g not in N or z < N[g][0]:
                N[g] = (z, p + str(q))
    V = N
k, p = V[0]
by = int(p[:-4], 2).to_bytes(94, 'big')
A = by[:-4].decode() + '|' + ','.join((str(m) for m, _ in M)) + '|' + ''.join((str(y) for _, y in M))
F = {}
for x in b['observations']:
    if 'base64' in x:
        r = base64.b64decode(x['base64'])
        s, pc, L, cr = struct.unpack('>HIHI', r[:12])
        o = []
        q = 0
        for ch in r[12:]:
            q = ch ^ q ^ (pc ^ s * 41) & 255
            o.append(q)
        o = bytes(o)
        if L == len(o) and zlib.crc32(o) == cr:
            F[s] = (pc, cr, o)
c = obs(b)[-1]
D = b''.join((F[i][2] for i in sorted(F)))
B = D[256:304].decode()
chk({}, A)
chk({}, B)
nxt(2, [A, B])
```

Round 11. Postfix Scriptorium is a postfix calculator with six unknown operators, found by trying all 720 assignments against the calibration set. Adjacent Powers is solved here by looking up the targets in the supplied probes.

```python
from ch import *
import itertools
a, b = recs(11)
o = obs(a)[0]

def rol(a, b):
    b %= 8
    return (a << b | a >> 8 - b) & 255
F = {'ADD': lambda a, b: a + b & 255, 'SUB': lambda a, b: a - b & 255, 'MUL': lambda a, b: a * b & 255, 'XOR': lambda a, b: a ^ b, 'ROL': rol, 'MIX': lambda a, b: 3 * a + 5 * b & 255}

def ev(e, m):
    s = []
    for t in e:
        if isinstance(t, str):
            r = s.pop()
            l = s.pop()
            s.append(F[m[t]](l, r))
        else:
            s.append(t)
    return s[-1]
R = []
for p in itertools.permutations(F):
    m = dict(zip(o['operators'], p))
    R.append((sum((ev(c['expression'], m) == c['result'] for c in o['calibration'])), p))
R.sort(reverse=True)
m = dict(zip(o['operators'], R[0][1]))
M = bytes((ev(e if isinstance(e, list) else e['expression'], m) for e in o['program']))
A = M.decode() + '|' + ','.join((f'{k}:{m[k]}' for k in sorted(m)))
o = obs(b)[0]
inv = {z: y for x, y, z in o['probes']}
B = ','.join((str(inv[t]) for t in o['target']))
chk({}, A)
chk(o, B)
nxt(11, [A, B])
```

Round 14. Carved Record Trail is a hash-linked record chain carved out of an image by magic, digest and CRC, then followed back from the terminal hash. Affine Transport is a feedback cipher with an affine byte map mod 256.

```python
from ch import *
import base64
a, b = recs(14)
o = obs(a)[0]
I = base64.b64decode(o['image'])
F = {}
i = -1
while (i := I.find(b'\x9dSR', i + 1)) >= 0:
    r = I[i + 3:]
    if len(r) < 23:
        continue
    L = r[22]
    bd = r[:23 + L]
    dg = r[23 + L:39 + L]
    cr = r[39 + L:43 + L]
    if len(cr) < 4 or hashlib.sha256(bd).digest()[:16] != dg or zlib.crc32(bd + dg) != int.from_bytes(cr, 'big'):
        continue
    F[dg] = (int.from_bytes(r[:2], 'big'), r[6:22], r[23:23 + L])
cur = bytes.fromhex(o['terminal'])
out = []
while cur in F:
    s, cur, pl = F[cur]
    out.insert(0, pl)
A = b''.join(out).decode()
X = {x['name']: x for x in b['observations']}
c = X['card.json']['json']
D = base64.b64decode(X['capture.bin']['base64'])
n, m, bb = max(((sum((m * x + k & 255 == y for x, y in c['calibration'])), m, k) for m in range(1, 256, 2) for k in range(256)))
iv = pow(m, -1, 256)
pv = c['initial_feedback']
P = bytearray()
for e in D:
    P.append((e - bb) * iv & 255 ^ pv)
    pv = e
B = P[256:304].decode('latin1')
chk(o, A)
chk({}, B)
nxt(14, [A, B])
```

### 6. Read the flag

The round 17 answers decrypt round 18, which is the flag.

## Flag

`BYPASS_CTF{4_fr3qu3ncy_c4rr13d_h0p3}`

## Notes

- Decoys in the captures: wrong-epoch and bad-CRC `SR9` frames, duplicate fragments, `FILL` chaff and the alternative `LDP3` parts. The digests in the two control messages rule them all out.
