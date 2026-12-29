# Joel's Tuning Fork

Forensics, 100 points

## Challenge

> A portable recorder recovered from a deserted cabin contains a series of short tones interspersed with unfamiliar calibration sounds. Tommy suspects the recording was used to carry a message rather than music. The original transmission appears to have survived, even though its timing and channels no longer sound as expected.

Handout: `Joels_Tuning_Fork.wav`. No remote target.

## Analysis

The WAV is mono 16-bit PCM at 16 kHz. Its `data` chunk is only 26,208 bytes (13,104 samples). After it comes a `CFG` chunk holding about 371 KB of JSON, starting at file offset 26260. The JSON explains the audio:

- Calibration: the first 32 frames hold a single impulse of amplitude 100 at frame 0. The recording is the source passed through a causal 5-tap filter `y[t] = sum h[d] * x[t-d]`, so `h` is samples 0 to 4 divided by 100.
- Bursts: there are six, one for each modulation (two-tone, phase, chirp, position, amplitude and "parallel", which is four sines with signs). Each symbol is a nibble, and each burst has its own affine label map `k = (a*x + b) mod 16` with `a` odd. The first three original labels are given as `known_prefix [1, 4, 10]`.
- Notebook: 19 sealed pages. Page `n` uses `key = SHA256(prev || salt)`, an HMAC-SHA256 keystream over `u16be(page) || u32be(counter)`, zlib, then a SHA-256 check. The first `prev` is the demodulated token, and each later one is the answer to the previous page.

The altered "timing and channels" in the description are the filter smearing and the per-burst label scrambling.

## Solution

### 1. Demodulate the bursts

For each symbol slot, build the 16 template waveforms from the formulas in the JSON (amplitude 1200), prepend the last 4 samples of the previous symbol, convolve with `h`, and keep the label with the smallest RMS error. Then solve `(a, b)` from the known prefix, invert the map, drop the 3 prefix symbols and join the nibbles into a hex token.

`python demod.py Joels_Tuning_Fork.wav` prints the token:

```python
import sys, json, hashlib, hmac, base64, zlib, numpy as np
d = open(sys.argv[1], 'rb').read()
x = np.frombuffer(d[44:44 + 26208], '<i2').astype(float)
j = json.loads(d[26260:26260 + 371097])
h = x[:5] / 100

def tpl(m, k, n):
    i = np.arange(n)
    t = i / n
    p = np.pi
    s = np.sin
    c = np.cos
    if m == 'two-tone':
        return (s(2 * p * (3 + k // 4) * t) + c(2 * p * (8 + k % 4) * t)) / 2
    if m == 'phase':
        return c(2 * p * 5 * t + p * k / 8)
    if m == 'chirp':
        return s(2 * p * (2 * t + (k + 2) * t * t / 2))
    if m == 'position':
        return np.where(16 * i // n == k, 1, -0.15)
    if m == 'amplitude':
        return (k - 7.5) / 8 * s(2 * p * 4 * t)
    return sum(((1 if k >> b & 1 else -1) * s(2 * p * (b + 2) * t) for b in range(4))) / 4
nib = []
for b in j['bursts']:
    n = b['symbol_samples']
    s = b['frame_start']
    N = b['frame_count'] // n
    src = np.zeros(4)
    ks = []
    res = []
    mar = []
    for q in range(N):
        y = x[s + q * n:s + q * n + n]
        e = []
        for k in range(16):
            w = np.concatenate([src, 1200 * tpl(b['mode'], k, n)])
            e.append(np.sqrt(np.mean((np.convolve(w, h)[4:4 + n] - y) ** 2)))
        o = np.argsort(e)
        k = int(o[0])
        ks.append(k)
        res.append(e[k])
        mar.append(e[o[1]])
        src = (1200 * tpl(b['mode'], k, n))[-4:]
    ab = [(a, c) for a in range(1, 16, 2) for c in range(16) if all(((a * v + c) % 16 == k for v, k in zip(b['known_prefix'], ks)))]
    print(b['mode'], N, ks, 'maxres', max(res), 'min2nd', min(mar), ab)
    a, c = ab[0]
    o = [(k - c) * pow(a, -1, 16) % 16 for k in ks]
    nib += o[3:]
tok = ''.join(('%x' % v for v in nib))
print('ANSWER token', tok)
nb = j['notebook']
salt = bytes.fromhex(nb['salt'])
prev = tok
```

A wrong demodulation shows up as an empty list of `(a, b)` solutions.

### 2. Notebook helper

Save this as `lib.py`. `adv(n, answer)` checks the answer to page `n` by decrypting page `n+1`, then saves and prints that page. `adv(0, token)` opens page 1 with the token from the previous step.

```python
import json, hashlib, hmac, base64, zlib

def load(path):
    d = open(path, 'rb').read()
    return json.loads(d[26260:26260 + 371097])['notebook']

def dec(nb, prev, n):
    p = nb['pages'][n - 1]
    key = hashlib.sha256(prev.encode() + bytes.fromhex(nb['salt'])).digest()
    B = base64.b64decode(p['body'])
    ks = b''.join((hmac.new(key, n.to_bytes(2, 'big') + c.to_bytes(4, 'big'), hashlib.sha256).digest() for c in range(len(B) // 32 + 1)))
    t = zlib.decompress(bytes((u ^ v for u, v in zip(B, ks))))
    assert hashlib.sha256(t).hexdigest() == p['sha256']
    return t

def show(o, ind=0, lim=1500):
    for k, v in o.items() if isinstance(o, dict) else enumerate(o):
        if isinstance(v, dict) or (isinstance(v, list) and v and isinstance(v[0], dict)):
            print(' ' * ind + str(k) + ':')
            show(v if isinstance(v, dict) else v[:4], ind + 2, lim)
            if isinstance(v, list):
                print(' ' * ind, 'count', len(v))
        else:
            s = v if isinstance(v, str) else json.dumps(v)
            print(' ' * ind + f'{k} [{len(s)}]:', s if k == 'description' else s[:lim])
import os
D = '.'

def page(n):
    return json.loads(open(f'{D}/page{n}.txt', encoding='utf8').read())

def adv(n, ans, lim=1500):
    t = dec(load('Joels_Tuning_Fork.wav'), ans, n + 1)
    open(f'{D}/page{n + 1}.txt', 'wb').write(t)
    print('OK', n, ans)
    try:
        show(json.loads(t), 0, lim)
    except ValueError:
        print(t)
```

### 3. Solve the 18 pages

| Page | Puzzle | Page | Puzzle |
|---|---|---|---|
| 1 | two overlapping spread-spectrum frames, pilot timing | 10 | 32-bit cell bit permutation and mask, noisy probes |
| 2 | 9-tap filter with bias, 9 replaced calibration readings | 11 | eight serial lanes with byte masks |
| 3 | dual-tone terminal with unknown symbol-to-pair map and clock factor | 12 | base32 with a permuted alphabet, CRC-filtered records |
| 4 | Hamming(7,4) through a scrambled serializer | 13 | quarter-turn phase increments, unknown permutation |
| 5 | affine model with one interaction term, 14 false rows | 14 | chirp slope alphabet, unknown symbol length |
| 6 | rate-1/3 convolutional encoder with unknown masks | 15 | fragments from two header revisions |
| 7 | invertible affine map over F257 | 16 | canonical Huffman, four missing code lengths, lane split |
| 8 | circular convolution kernel over F257 | 17 | polynomial-coded stripes over a prime |
| 9 | block substitution plus positional permutation | 18 | PPM calibration film, 4-bit symbols |

Four of the solvers are shown here. The others are listed by technique only.

Page 1, two overlapping spread-spectrum frames. The pilot reveals the chip timing (a base length plus one extra sample every `p` chips). Correlating every start offset and chip code against the sync word finds the frames. Hamming(7,4) decoding and a CRC32 pick the real one.

```python
from lib import *
import numpy as np
j = json.loads(open('page1.txt').read())
E = j['evidence']
x = np.frombuffer(base64.b64decode(E[0]['base64']), '<i2').astype(float)
pl = np.sign(np.frombuffer(base64.b64decode(E[1]['base64']), '<i2'))
R = E[2]['json']
codes = np.array(R['chip_candidates'])
sync = np.array([1 if c == '1' else -1 for c in R['sync']])

def lens(b, p, n):
    return np.array([b + (i % p == 0) for i in range(1, n + 1)])
for b in R['base_candidates']:
    for p in R['extra_period_candidates']:
        w = np.concatenate([np.full(l, 1 - 2 * (i % 2)) for i, l in enumerate(lens(b, p, 400))])[:len(pl)]
        if len(w) == len(pl) and abs((w * pl).sum()) == len(pl):
            B, P = (b, p)
nb = 16 + 36 * 14
L = lens(B, P, nb * 31)
ed = np.concatenate([[0], np.cumsum(L)])
cand = []

def bits(y, st, c):
    cs = np.concatenate([[0], np.cumsum(y)])
    e = np.minimum(st + ed, len(y))
    ch = (cs[e[1:]] - cs[e[:-1]]) / L
    return ch.reshape(-1, 31) @ codes[c] / 31
for st in range(R['start_interval'][0], R['start_interval'][1] + 1):
    for c in range(len(codes)):
        z = bits(x, st, c)
        cand.append((abs(z[:16] @ sync) / 16, st, c, z[:16] @ sync > 0, abs(z).mean()))
cand.sort(reverse=True)

def ham(z):
    b = (z > 0).astype(int).reshape(7, -1).T
    o = []
    for w in b:
        w = w.copy()
        s = 0
        for i in range(7):
            if w[i]:
                s ^= i + 1
        if s:
            w[s - 1] ^= 1
        o.append(w[2] * 8 + w[4] * 4 + w[5] * 2 + w[6])
    return bytes((o[i] * 16 + o[i + 1] for i in range(0, len(o), 2)))
for _, st, c, pos, a in cand[:12]:
    z = bits(x, st, c) * (1 if pos else -1)
    m = ham(z[16:])
    if zlib.crc32(m[:32]) == int.from_bytes(m[32:], 'big'):
        adv(1, m[:32].decode())
        break
```

Page 4, Hamming(7,4) through a scrambled serializer. The training pairs give the lane permutation and polarity, and nearest-codeword decoding fixes the errors.

```python
from lib import *
import numpy as np, itertools
E = page(4)['evidence']
cap = E[0]['json']
C = E[1]['json']

def enc(n):
    a, b, c, d = (n >> 3 & 1, n >> 2 & 1, n >> 1 & 1, n & 1)
    return [a ^ b ^ d, a ^ c ^ d, a, b ^ c ^ d, b, c, d]
G = np.array([enc(n) for n in range(16)])
K = np.array([G[k] for k, _ in C['training']])
O = np.array([o for _, o in C['training']])
perm = []
pol = []
for i in range(7):
    s = [(K[:, c] ^ O[:, i] == p).mean() for c in range(7) for p in (0, 1)]
    b = int(np.argmax(s))
    perm.append(b // 2)
    pol.append(b % 2)
W = cap['word_count']
bits = np.array([int(c) for c in cap['bits']]).reshape(7, W)
tg = {t['tag']: t['actual_plane'] for t in C['plane_tags']}
w = np.zeros((W, 7), int)
for r, t in zip(bits, cap['planes']):
    a = tg[t]
    w[:, perm[a]] = r ^ pol[a]
d = [int((G != v).sum(1).argmin()) for v in w]
m = bytes((d[i] * 16 + d[i + 1] for i in range(0, W, 2)))
if zlib.crc32(m[:-4]) == int.from_bytes(m[-4:], 'big'):
    adv(4, m[:-4].decode() + '|' + ','.join(map(str, perm)) + '|' + ''.join(map(str, pol)))
```

Page 6, rate-1/3 convolutional code with unknown generator masks. For each output, test all 31 masks and both polarities against the training data and take the one with the fewest errors, then run Viterbi over 16 states.

```python
from lib import *
import numpy as np
E = page(6)['evidence']
C = E[0]['json']
T = E[1]['json']['training']
par = lambda v: bin(v).count('1') & 1
err = np.zeros((3, 32, 2), int)
tot = 0
for t in T:
    h = 0
    for i, c in enumerate(t['input']):
        x = h << 1 | int(c)
        h = x & 15
        tot += 1
        for o in range(3):
            v = int(t['output'][3 * i + o])
            for m in range(1, 32):
                e = par(x & m) ^ v
                err[o, m, 0] += e
                err[o, m, 1] += 1 - e
err[:, 0] = 10 ** 9
M = []
Po = []
for o in range(3):
    f = err[o].ravel()
    a = f.argsort()
    M.append(int(a[0] // 2))
    Po.append(int(a[0] % 2))
r = [int(c) for c in C['encoded']]
N = len(r) // 3
cost = [0] + [10 ** 9] * 15
bp = []
for i in range(N):
    nc = [10 ** 9] * 16
    b = [None] * 16
    for s in range(16):
        for u in (0, 1):
            x = s << 1 | u
            c = cost[s] + sum((par(x & M[o]) ^ Po[o] != r[3 * i + o] for o in range(3)))
            if c < nc[x & 15]:
                nc[x & 15] = c
                b[x & 15] = (s, u)
    cost = nc
    bp.append(b)
s = 0
o = []
for b in bp[::-1]:
    s, u = b[s]
    o.append(u)
o = o[::-1][:-4]
m = bytes((int(''.join(map(str, o[i:i + 8])), 2) for i in range(0, len(o), 8)))
if zlib.crc32(m[:-4]) == int.from_bytes(m[-4:], 'big'):
    adv(6, m[:-4].decode() + '|' + ','.join(map(str, M)) + '|' + ''.join(map(str, Po)))
```

Page 16, canonical Huffman code with four missing lengths. Try each assignment of the erased lengths together with every position of the two inverted bursts, undo the lane split, and keep the decoding with the right length and CRC32.

```python
from lib import *
from itertools import permutations
J = page(16)['evidence'][0]['json']
PL = J['partial_lengths']
U = sorted((k for k in PL if PL[k] is None))
T = J['transmitted_bits']
N = len(T)
pos = [i for l in range(J['lanes']) for i in range(l, N, J['lanes'])]
bu = [[(s, l) for l in J['burst_lengths'] for s in range(a, b - l + 1)] for a, b in J['burst_windows']]
books = []
for pm in set(permutations(J['erased_length_multiset'])):
    L = dict(PL)
    L.update(zip(U, pm))
    c = 0
    pl = 0
    d = {}
    for l, ch in sorted(((l, ch) for ch, l in L.items())):
        c <<= l - pl
        pl = l
        d[format(c, f'0{l}b')] = ch
        c += 1
    books.append((pm, d))
sol = []
for x in bu[0]:
    for y in bu[1]:
        t = list(T)
        for s, l in (x, y):
            for i in range(s, s + l):
                t[i] = '10'[int(t[i])]
        o = [''] * N
        for p, b in zip(pos, t):
            o[p] = b
        for pm, d in books:
            w = ''
            m = ''
            for b in o:
                w += b
                if w in d:
                    m += d[w]
                    w = ''
            if not w and len(m) == J['plaintext_length'] and (zlib.crc32(m.encode()) == J['crc32']):
                sol.append((m, x, y, pm))
for m, x, y, pm in sol:
    try:
        adv(16, f'{m}|{x[0]}:{x[1]},{y[0]}:{y[1]}|' + ','.join((f'{c}:{l}' for c, l in zip(U, pm))))
        break
    except Exception as e:
        pass
```

### 4. Read the flag

The page 18 answer opens page 19, which is the flag.

## Flag

`BYPASS_CTF{qu137_57r1n95_571ll_51n9}`
