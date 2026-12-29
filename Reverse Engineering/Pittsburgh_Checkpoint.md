# Pittsburgh Checkpoint

Reverse Engineering | 150 points

## Challenge

Author: jasuskixd

Inside a deserted Pittsburgh checkpoint, an old FEDRA controller survived long after its operators disappeared. Its memory contains unfamiliar instructions, diagnostic traces and several recorded program states. Its final output may still be recoverable if the behavior of the machine can be reconstructed from the surviving records.

Handout: Pittsburgh_Checkpoint.cvm

Flag format: `BYPASS_CTF{...}`

## Files

- `Pittsburgh_Checkpoint.cvm` (about 520 KB): a custom container. It has a 4-byte magic (`CVM9`), a little-endian JSON length, the JSON, 15552 bytes of bytecode and an encrypted archive.

## Analysis

The container describes a made-up virtual machine whose register numbers and opcodes are scrambled. The JSON includes enough evidence to undo that: register fingerprints, and calibration snapshots that show the machine state before and after a single instruction.

There are three layers:

1. Nine VM modules, whose final states give a key.
2. A second, different VM (`CVM3`), which has to be run backwards to get a dispatch token.
3. An archive of 17 records (`ARCV`), each keyed by the answers to the previous one.

The second and third layers follow the same design as Clockwork Requiem from the same CTF.

## Solution

### 1. The nine modules

For each module:

1. Map physical registers to logical ones by matching fingerprints.
2. Run every known operation against the 64 calibration snapshots and keep the ones that give the recorded result. This leaves one operation per opcode.
3. Run the module's three programs to the end.

The 27 final states, written as compact JSON and hashed with SHA-256, give the token. The archive is XORed with an HMAC-SHA256 keystream and compressed with zlib.

```python
# usage: python stage1.py Pittsburgh_Checkpoint.cvm stage2.bin
import json, sys, hashlib, hmac, zlib, itertools
d = open(sys.argv[1], 'rb').read()
n = int.from_bytes(d[4:8], 'little')
j = json.loads(d[8:8 + n])
body = d[8 + n:]
L = j['bytecode_length']
code = body[:L]
ct = body[L:]
OPS = list(j['operations'])

def step(op, a, b, c, i, R, M, pc):
    pc += 1
    x, y = (R[b], R[c])
    m = (x + i) % 16
    v = None
    if op == 'MOV':
        v = x
    elif op == 'ADD':
        v = x + y
    elif op == 'SUB':
        v = x - y
    elif op == 'XOR':
        v = x ^ y
    elif op == 'AND':
        v = x & y
    elif op == 'OR':
        v = x | y
    elif op == 'ROL':
        s = (y + i) % 16
        v = x << s | x >> 16 - s
    elif op == 'MUL':
        v = x * y
    elif op == 'LOADI':
        v = i
    elif op == 'LOAD':
        v = M[m]
    elif op == 'STORE':
        M[m] = R[a]
    elif op == 'SWAP':
        R[a], R[b] = (R[b], R[a])
    elif op == 'JNZ':
        if R[a]:
            pc = i
    elif op == 'CMPLT':
        v = int(x < y)
    elif op == 'ADC':
        v = x + y + (i & 1)
    elif op == 'NOT':
        v = ~x
    else:
        raise Exception(op)
    if v is not None:
        R[a] = v & 0xffff
    return pc

terms = []
for m in j['modules']:
    fp = m['logical_register_fingerprints']
    mp = {p: fp.index(f) for p, f in m['physical_probe']}
    cand = {}
    for c in m['calibrations']:
        o, a, b, cc, i = c['word']
        ok = set()
        for op in OPS:
            R, M, pc = ([*c['before'][0]], [*c['before'][1]], c['before'][2])
            pc = step(op, mp[a], mp[b], mp[cc], i, R, M, pc)
            if [R, M, pc] == c['after']:
                ok.add(op)
        cand[o] = cand.get(o, set(OPS)) & ok
    while True:
        ch = False
        for o, s in cand.items():
            if len(s) == 1:
                for q, t in cand.items():
                    if q != o and t & s:
                        t -= s
                        ch = True
        if not ch:
            break
    print(m['module'], mp, len(cand), {o: s for o, s in cand.items() if len(s) != 1})
    for p in m['programs']:
        R, M, pc = ([*p['initial_registers']], [*p['initial_memory']], 0)
        k = 0
        while pc < p['words']:
            w = code[p['offset'] + 6 * pc:][:6]
            pc = step(next(iter(cand[w[0]])), mp[w[1]], mp[w[2]], mp[w[3]], w[4] | w[5] << 8, R, M, pc)
            k += 1
            if k > 10 ** 7:
                print('loop', p['offset'])
                break
        terms.append([R, M, pc])
        print(p['offset'], k, pc)
tok = hashlib.sha256(json.dumps(terms, separators=(',', ':')).encode()).hexdigest()
print('token', tok)
A = j['archive']
key = hashlib.sha256(tok.encode()).digest()
non = bytes.fromhex(A['nonce'])
ks = b''.join((hmac.new(key, non + i.to_bytes(4, 'big'), hashlib.sha256).digest() for i in range(len(ct) // 32 + 1)))
pt = zlib.decompress(bytes((a ^ b for a, b in zip(ct, ks))))
print(len(pt), A['bytes'], hashlib.sha256(pt).hexdigest() == A['sha256'], pt[:64])
open(sys.argv[2], 'wb').write(pt)
```

### 2. The second machine

Stage 2 is a 4-byte magic followed by chunks (tag, big-endian length, data). This splits them into files:

```python
# usage: python split.py stage2.bin chunks
import sys
d = open(sys.argv[1], 'rb').read()
p = 4
while p < len(d):
    t = d[p:p + 4]
    n = int.from_bytes(d[p + 4:p + 8], 'big')
    open(sys.argv[2] + '/' + t.decode() + '.bin', 'wb').write(d[p + 8:p + 8 + n])
    p += 8 + n
```

The `TRCE`, `PROG` and `TERM` chunks describe the machine:

1. Instruction bytes are masked: `(a^0x84, b^0xf8, op^0xca)`.
2. The exported state is a permutation of 80 bytes with an XOR mask. Both come from a majority vote over the 100 recorded traces.
3. The seven opcode numbers are shuffled. All permutations are tested against the traces.
4. Every operation is invertible, so running `PROG` backwards from the state in `TERM` recovers the initial state.

The initial state contains a `DISPATCH-...` token with a valid CRC32.

```python
# usage: python vm3.py chunks
import sys, itertools, zlib
from collections import Counter
D = sys.argv[1] + '/'
R = lambda n: open(D + n + '.bin', 'rb').read()

def dec(P):
    return [(P[i + 2] ^ 0xca, P[i] ^ 0x84, P[i + 1] ^ 0xf8) for i in range(0, len(P) // 3 * 3, 3)]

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

def inv(s, o, a, b):
    if o == 1:
        s[a] = s[a] - b & 255
    elif o == 2:
        step(s, 2, a, 8 - (b & 7) & 7)
    elif o == 4:
        s[a] = s[a] - s[b] & 255
    elif o == 5:
        s[a] = s[a] * pow(2 * b + 1, -1, 256) & 255
    else:
        step(s, o, a, b)

t = R('TRCE')
p = 0
S = []
while p < len(t):
    n = t[p]
    S.append((t[p + 1:p + 81], dec(t[p + 81:p + 81 + 3 * n]), t[p + 81 + 3 * n:p + 161 + 3 * n]))
    p += 161 + 3 * n
print(len(S), Counter((i[0] for _, I, _ in S for i in I)), max((max(i[1:]) for _, I, _ in S for i in I)))
M = []
for j in range(80):
    v, i, c = max(((lambda cv: (cv[1], i, cv[0]))(Counter((b[i] ^ e[j] for b, _, e in S)).most_common(1)[0]) for i in range(80)))
    M.append((i, c, v))
print(len({m[0] for m in M}), min((m[2] for m in M)))

def unexp(e):
    s = [0] * 80
    for j, (i, c, _) in enumerate(M):
        s[i] = e[j] ^ c
    return s

U = [(b, I, unexp(e)) for b, I, e in S]
res = []
for pm in itertools.permutations(range(7)):
    g = 0
    for b, I, e in U[:25]:
        s = list(b)
        try:
            for o, x, y in I:
                step(s, pm[o], x, y)
        except IndexError:
            continue
        g += s == e
    res.append((g, pm))
res.sort(reverse=True)
print(res[:4])
pm = res[0][1]
g = 0
for b, I, e in U:
    s = list(b)
    for o, x, y in I:
        step(s, pm[o], x, y)
    g += s == e
print('traces ok', g)
s = unexp(R('TERM'))
for o, a, b in reversed(dec(R('PROG'))):
    inv(s, pm[o], a, b)
s = bytes(s)
print(s)
n = s[2]
d = s[3:3 + n]
print(d, zlib.crc32(d).to_bytes(4, 'big') == s[3 + n:7 + n])
open(D + 'dispatch.txt', 'wb').write(d)
```

### 3. The archive

Each record is XORed with `SHAKE256("SE" || seq || previous answers)` and then decompressed. Records 1 to 16 hold two puzzles each, in tagged fields. The record reader for `ARCV.bin`:

```python
import sys, struct, hashlib, zlib

def records(b):
    o = 0
    while o < len(b):
        n = struct.unpack('>I', b[o:o + 4])[0]
        yield b[o + 4:o + 4 + n]
        o += 4 + n

def opn(ct, seq, prev):
    k = hashlib.shake_256(b'SE' + struct.pack('>I', seq) + prev).digest(len(ct))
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
```

`opn(records[0], 1, token)` opens the first record. `prev` for the later ones is the two answers to the previous record, joined by a line feed.

Most puzzles have the same titles as those in Clockwork Requiem and the same solvers work on them. Those are not covered here. The ones without a counterpart were both puzzles in record 8, the first in record 11 and the second in record 16.

Record 11, first puzzle: each instruction label is an unknown step `s[i] = a*s[j] + b + s[i] (mod p)`. The constants are fitted from the probes, then the program is run backwards from the terminal state. `observations.json` is the data attached to the puzzle:

```python
import sys, json, hashlib
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
cj = lambda v: ','.join(map(str, v))
d = json.load(open(sys.argv[1]))  # observations.json
p = d['p']
M = {}
for L in sorted({x[0] for x in d['probes']}):
    P = [x for x in d['probes'] if x[0] == L]
    best = (0,)
    for i in range(5):
        for j in range(5):
            if i == j:
                continue
            for x in range(len(P)):
                for y in range(x):
                    u, v = (P[x], P[y])
                    q = (u[1][j] - v[1][j]) % p
                    if not q:
                        continue
                    f = lambda w: (w[2][i] - w[1][i]) % p
                    a = (f(u) - f(v)) * pow(q, -1, p) % p
                    b = (f(u) - a * u[1][j]) % p
                    if a:
                        best = max(best, (sum(((f(w) - a * w[1][j] - b) % p == 0 for w in P)), i, j, a, b))
    print(L, len(P), best)
    M[L] = best[1:]
s = d['terminal'][:]
for L in reversed(d['program']):
    i, j, a, b = M[L]
    s[i] = (s[i] - a * s[j] - b) % p
r = cj(s)
print(r, sha(r) == d['answer_sha256'])
```

Record 16, second puzzle (Predicate Machine): each opcode compares two registers modulo 3, 5, 7 or 11 and then adds or XORs. The right assignment of moduli reproduces all the probes, and the program is again reversed:

```python
import sys, json, hashlib, itertools
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
d = json.load(open(sys.argv[1]))  # observations.json
ops = sorted({i[0] for i in d['program']})
for pm in itertools.permutations((3, 5, 7, 11)):
    M = dict(zip(ops, pm))
    g = 0
    for s, I, e in d['probes']:
        s = s[:]
        for o, a, b, c in I:
            m = M[o]
            s[a] = s[a] + s[b] & 255 if s[b] % m < s[c] % m else s[a] ^ s[c]
        g += s == e
    if g == len(d['probes']):
        s = d['terminal'][:]
        for o, a, b, c in reversed(d['program']):
            m = M[o]
            s[a] = s[a] - s[b] & 255 if s[b] % m < s[c] % m else s[a] ^ s[c]
        r = bytes(s).hex()
        print(M, r, sha(r) == d['answer_sha256'])
```

Record 17 decompresses to the flag.

## Flag

```
BYPASS_CTF{7h3_8r0k3n_9473_r3m3m83r5}
```

## Verification

Verified:

- The calibration snapshots leave exactly one operation per opcode in all nine modules.
- The SHA-256 of stage 2 matches the value in the header.
- All 100 traces of the second machine are reproduced.
- The dispatch token has a valid CRC32.
- Each archive record only decompresses with the correct answers to the one before it.
