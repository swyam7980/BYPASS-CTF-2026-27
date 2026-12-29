# Seattle Subway Echo

Forensics | 150 points

## Challenge

Author: jasuskixd

Beneath the ruined streets of Seattle, a recording device captured overlapping sounds from a deserted subway passage. The tunnel carried each sound along several paths, leaving echoes that obscure the sources of the original transmission. A few isolated sounds were recorded before the interference began. The message itself remains buried in the recording.

Handout: Seattle_Subway_Echo.wav

Flag format: `BYPASS_CTF{...}`

## Files

- `Seattle_Subway_Echo.wav` (about 425 KB): a stereo WAV with 1568 audio frames and two extra chunks. `bCFG` is a JSON specification and `bDAT` is an encrypted archive. The archive makes up most of the file.

## Analysis

The audio is a model of two sources recorded by two microphones, with echoes. Each of its 14 segments has its own 2x2 echo channel with 14 taps.

The "isolated sounds" in the description are calibration impulses at frames 0 and 20 of each segment. One impulse per source is enough to measure the complete channel. With the channel known, the echoes can be removed exactly, one frame at a time.

The recovered data is a key for the archive, which holds a second WAV and then a chain of puzzles.

## Solution

### 1. Remove the echoes

The impulses give the channel matrices `H[0]` to `H[13]`. The sources then follow from causal deconvolution:

```
x[t] = H[0]^-1 * ( y[t] - sum of H[d] * x[t-d] )
```

At readout frames 40, 44, 48 and so on, each source value divided by 70, plus 8, is a number from 0 to 15. The nibbles combine into 196 bytes, used as a lowercase hex string (the token).

### 2. Decrypt the archive

The key is `SHA256(token)` and the keystream is `HMAC-SHA256(key, nonce || counter)`. After the XOR and zlib, the output is another RIFF WAV. Steps 1 and 2 as code:

```python
# usage: python solve.py Seattle_Subway_Echo.wav   (writes layer2.bin)
import json, sys, struct, hashlib, hmac, zlib
import numpy as np

def chunks(d):
    p = 12
    r = {}
    while p + 8 <= len(d):
        n = struct.unpack('<I', d[p + 4:p + 8])[0]
        r[d[p:p + 4]] = d[p + 8:p + 8 + n]
        p += 8 + n + (n & 1)
    return r

d = open(sys.argv[1], 'rb').read()
c = chunks(d)
cfg = json.loads(c[b'bCFG'])
a = np.frombuffer(c[b'data'], '<i2').reshape(-1, 2).astype(int)
tok = b''
resid = 0
for s in sorted(cfg['capture']['segments'], key=lambda s: s['segment']):
    y = a[s['start_frame']:s['start_frame'] + s['frames']] / 100
    H = np.zeros((14, 2, 2))
    for t, src, amp in s['calibration_impulses']:
        H[:, :, src] = y[t:t + 14] * 100 / amp
    y = y * 100
    Hi = np.linalg.inv(H[0])
    T = s['readout_start']
    x = np.zeros((len(y), 2))
    for t in range(T, len(y)):
        v = y[t].copy()
        for k in range(1, min(13, t - T) + 1):
            v -= H[k] @ x[t - k]
        x[t] = np.round(Hi @ v)
        resid = max(resid, abs(v - H[0] @ x[t]).max())
    q = x[T:T + 4 * s['symbol_pairs']:4] / 70 + 8
    assert (q == np.round(q)).all() and q.min() >= 0 and (q.max() < 16), q
    tok += bytes((int(h) << 4 | int(l) for h, l in q))
tok = tok.hex().encode()
print('resid', resid, tok)
ar = cfg['archive']
key = hashlib.sha256(tok).digest()
n = bytes.fromhex(ar['nonce'])
ct = c[cfg['archive_chunk'].encode()]
ks = b''.join((hmac.new(key, n + struct.pack('>I', i), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1)))
o = zlib.decompressobj()
pt = o.decompress(bytes((x ^ y for x, y in zip(ct, ks))), 50000000)
assert len(pt) == ar['bytes'] and hashlib.sha256(pt).hexdigest() == ar['sha256']
open('layer2.bin', 'wb').write(pt)
```

### 3. Decode the tones

The inner audio splits into blocks of 384 samples. Each block has two tones. The first 32 blocks are a pilot for the alphabet `A-Z2-7`, and the rest is Base32 text:

```python
import json, zlib, base64
import numpy as np
# chunks() as above
c = chunks(open('layer2.bin', 'rb').read())
cfg = json.loads(c[b'ecOR'])
a = np.frombuffer(c[b'data'], '<i2').reshape(-1, 384).astype(float)
F = np.abs(np.fft.rfft(a, axis=1))

def r(f):
    A, B = (np.sort(f[12:20]), np.sort(f[32:40]))
    return ((int(f[12:20].argmax()), int(f[32:40].argmax())), min(A[-1] / A[-2], B[-1] / B[-2]))

S = [r(f) for f in F]
print('min margin', min((s[1] for s in S)))
al = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
m = {S[i][0]: al[i] for i in range(32)}
print('pilots', len(m))
t = ''.join((m.get(s[0], '?') for s in S[32:]))
print(t)
if '?' not in t:
    for cut in range(0, 8):
        try:
            raw = base64.b32decode(t[:len(t) - cut] + '=' * (-(len(t) - cut) % 8))
        except Exception as e:
            continue
        print(cut, raw, zlib.crc32(raw) == cfg['dispatch_crc'])
```

```
DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6
```

### 4. Walk the chain

The `ecAR` chunk holds 19 ciphertexts:

```python
# rec.py
import struct, hashlib, zlib, json
# chunks() as above
D = 'DISPATCH-056C3A5BCCB80AF4F448202B60023B0B7C2BD61C4EA6D1E6'
b = chunks(open('layer2.bin', 'rb').read())[b'ecAR']
p = 0
L = []
while p < len(b):
    n = struct.unpack('>I', b[p:p + 4])[0]
    L.append(b[p + 4:p + 4 + n])
    p += 4 + n

def dec(seq, prev):
    ct = L[seq - 1]
    ks = hashlib.shake_256(b'EC' + struct.pack('>I', seq) + prev.encode()).digest(len(ct))
    return zlib.decompress(bytes((x ^ y for x, y in zip(ct, ks))))

def recs(pt):
    if pt[:4] != b'LNP3':
        return pt
    p = 4
    r = []
    while p < len(pt):
        n = struct.unpack('<I', pt[p:p + 4])[0]
        r.append(json.loads(pt[p + 4:p + 4 + n]))
        p += 4 + n
    return r
```

`prev` is the dispatch token first, then the two answers to the previous record joined by a line feed. Records 1 to 18 hold two puzzles each:

| Record | Puzzles |
|---|---|
| 1 | Rational Refraction; Rotated Bit Bus |
| 2 | Prism Matrix; Broken Telegraph: Lost Codebook |
| 3 | Resonance Kernel; Fractional Press |
| 4 | Differential Phase; Unwritten Parities |
| 5 | Numbered Shares; State Echo |
| 6 | Chirp Alphabet; Reordered Alphabet |
| 7 | Lane Permutation; Black Pendulum: Phantom Clock |
| 8 | Binary Lattice; Textile Codec |
| 9 | Eight-Lane Stegogram; Circular Multiplication |
| 10 | Residue Chronicle; Field of Mirrors |
| 11 | Differential Stream; Quadrature Watermark |
| 12 | Frozen Recurrence; Phase Mesh |
| 13 | Column Cipher; Quiet Carrier: Overlapping Frames |
| 14 | Unglossed Register; Trellis Echo |
| 15 | Carry Cipher; Sheared Codebook |
| 16 | Nonlinear Parity; Interaction Ghost |
| 17 | Archive of Echoes: Broken Directory; Parity Cathedral: Twin Choirs |
| 18 | Scarred Inscription; Spectrum Card |

Two of these are shown in code. The others are not covered here.

Rotated Bit Bus (record 1): every output bit is one input bit, possibly inverted. The probes identify the best match for each, and the mapping is then undone on the target words. `R` is `recs(dec(1, D))`:

```python
import hashlib
o = R[1]['observations'][0]['json']
pr = o['probes']
bit = lambda v, i: v >> i & 1
perm = []
mask = 0
for j in range(32):
    best = max(((sum((bit(a, i) ^ bit(b, j) == c for a, b in pr)), i, c) for i in range(32) for c in (0, 1)))
    perm.append(best[1])
    mask |= best[2] << j
assert sorted(perm) == list(range(32))
msg = b''
for t in o['target']:
    v = 0
    for j in range(32):
        v |= (bit(t, j) ^ bit(mask, j)) << perm[j]
    msg += v.to_bytes(4, 'little')
a2 = msg.decode()
print(repr(a2), hashlib.sha256(a2.encode()).hexdigest() == o['answer_sha256'])
```

Textile Codec (record 8): run lengths over a move-to-front index stream, then a Burrows-Wheeler transform. A CRC selects the row, and also links each part to the previous one. Here `R` is record 8:

```python
import sys, json, hashlib, base64, zlib, struct, itertools
from collections import Counter
o = R[1]['observations']
card = o[0]['json']
cal = o[1]['json']
tab = [None] * 95
for w in cal['witnesses']:
    tab[w['index']] = Counter(w['observations']).most_common(1)[0][0]
F = [(w['name'], base64.b64decode(w['base64'])) for w in o[2:]]

def dec(b):
    crc, size, prv = struct.unpack('>IHB', b[:7])
    rs = b[7:]
    if len(rs) % 2:
        return None
    t = list(tab)
    L = bytearray()
    for i in range(0, len(rs), 2):
        cnt, ix = (rs[i], rs[i + 1])
        if cnt == 0 or ix >= 95:
            return None
        for _ in range(cnt):
            ch = t.pop(ix)
            t.insert(0, ch)
            L.append(ch)
        if len(L) > size:
            return None
    if len(L) != size:
        return None
    order = sorted(range(size), key=lambda i: (L[i], i))
    i = order[0]
    s = bytearray()
    for _ in range(size):
        s.append(L[i])
        i = order[i]
    s = bytes(s) * 2
    for p in range(size):
        if zlib.crc32(s[p:p + size]) == crc:
            return (s[p:p + size], crc, prv)

good = {}
for n, b in F:
    r = dec(b)
    if r:
        good.setdefault(r[0], (r, []))[1].append(n)
for h, (r, ns) in sorted(good.items()):
    print(h[:3], r[1] & 255, r[2], ns)
byidx = {}
for h, (r, ns) in good.items():
    byidx.setdefault(int(h[:2]), []).append(r)
chain = []
prev = 0
for k in range(card['parts']):
    c = [r for r in byidx.get(k, []) if r[2] == prev & 255 or k == 0]
    assert len(c) == 1, (k, c)
    chain.append(c[0])
    prev = c[0][1]
print('terminal ok', prev == card['terminal_crc32'])
for name, blob in [('full', b''.join((r[0] for r in chain))), ('msg', b''.join((r[0][3:] for r in chain)))]:
    print(name, hashlib.sha256(blob).hexdigest() == card['archive_sha256'])
a2 = b''.join((r[0][3:] for r in chain)).decode()
print(a2)
```

Record 19 decrypts to the flag.

## Flag

```
BYPASS_CTF{7h3_w4ll5_wh15p3r_84ck}
```

## Verification and dead ends

Verified:

- Every readout value is asserted to be a whole number from 0 to 15.
- The inner WAV matches the length and SHA-256 in the specification.
- The dispatch token passes its CRC32.
- Each record only decompresses with the correct previous answers.

The easy mistake in Textile Codec is the run-length layer: it repeats indices in the move-to-front stream, not output characters.
