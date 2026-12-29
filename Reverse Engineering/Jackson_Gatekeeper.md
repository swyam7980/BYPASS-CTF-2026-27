# Jackson Gatekeeper

Category: Reverse Engineering. Points: 100.

## Challenge

The control unit from Jackson’s old gate has stopped responding to its operators. Its surviving diagnostics include examples of the controller interpreting unfamiliar instructions. Tommy believes the device stored more than the usual entry and exit records; restoring its intended program behavior may reveal what it remembered.

The handout is `Jackson_Gatekeeper.bin`. It has a `JGATE4` header, a JSON document and 7200 bytes of bytecode after the JSON.

## Analysis

The controller is a small stack machine with eight registers and 16-bit values. Each instruction is an opcode byte followed by a 16-bit argument. The JSON describes all 16 operations but not their opcode numbers, and each of the five modules uses its own numbering.

Every module comes with 80 calibration examples showing the machine before and after one instruction, which is enough to work out the numbering. Running the 20 programs (four per module) then gives a token that unlocks a chain of 20 puzzles.

## Solution

### 1. Recover the opcodes and run the programs

Start with every operation possible for each opcode and remove those that do not reproduce a calibration example. When an opcode has one candidate left, remove that operation from the others. Then run each program and collect its final `[stack, registers, pc]` in module order. The SHA-256 of the compact JSON list is the token.

```python
import sys, json, hashlib, hmac, struct, base64, zlib, itertools
b = open('Jackson_Gatekeeper.bin', 'rb').read()
o, e = json.JSONDecoder().raw_decode(b.decode('latin1'), 11)
P = b[e:]
M = 65535

def step(op, a, st, r, pc):
    s = list(st)
    r = list(r)
    n = pc + 1
    if op == 'PUSH':
        s.append(a)
    elif op == 'LOAD':
        s.append(r[a % 8])
    elif op == 'SAVE':
        r[a % 8] = s.pop()
    elif op in ('ADD', 'SUB', 'XOR', 'AND', 'OR', 'MUL'):
        y = s.pop()
        x = s.pop()
        s.append({'ADD': x + y, 'SUB': x - y, 'XOR': x ^ y, 'AND': x & y, 'OR': x | y, 'MUL': x * y}[op] & M)
    elif op == 'ROT':
        k = a % 16
        x = s.pop()
        s.append((x << k | x >> 16 - k) & M)
    elif op == 'DUP':
        s.append(s[-1])
    elif op == 'SWAP':
        s[-1], s[-2] = (s[-2], s[-1])
    elif op == 'DROP':
        s.pop()
    elif op == 'NEG':
        s.append(-s.pop() & M)
    elif op == 'SELECT':
        c = s.pop()
        y = s.pop()
        x = s.pop()
        s.append(x if c else y)
    elif op == 'JNZ':
        if s.pop():
            n = a
    return [s, r, n]
OPS = list(o['possible_operations'])
res = []
for m in o['modules']:
    c = {}
    for q in m['calibration']:
        w, a = q['word']
        c.setdefault(w, set(OPS))
        c[w] = {x for x in c[w] if step(x, a, *q['before']) == q['after']}
    ch = True
    while ch:
        ch = False
        for w in c:
            if len(c[w]) == 1:
                for v in c:
                    if v != w and c[w] & c[v]:
                        c[v] -= c[w]
                        ch = True
    T = {w: next(iter(s)) for w, s in c.items()}
    for p in m['programs']:
        st, r, pc = (p['initial_stack'], p['initial_registers'], 0)
        n = 0
        while pc < p['words'] and n < 10 ** 7:
            i = p['offset'] + 3 * pc
            st, r, pc = step(T[P[i]], P[i + 1] | P[i + 2] << 8, st, r, pc)
            n += 1
        res.append([st, r, pc])
tok = hashlib.sha256(json.dumps(res, separators=(',', ':')).encode()).hexdigest()
```

### 2. Open the notebook

Each note is encrypted with a key made from the previous answer and a fixed salt, and has a published SHA-256:

```python
N = o['notebook']
salt = bytes.fromhex(N['salt'])

def dec(n, ans):
    g = N['pages'][n - 1]
    body = base64.b64decode(g['body'])
    k = hashlib.sha256(ans.encode() + salt).digest()
    ks = b''.join((hmac.new(k, struct.pack('>HI', n, i), hashlib.sha256).digest() for i in range(len(body) // 32 + 1)))
    try:
        t = zlib.decompress(bytes((x ^ y for x, y in zip(body, ks))))
    except Exception as x:
        return None
    return t if hashlib.sha256(t).hexdigest() == g['sha256'] else None
note = json.loads(dec(1, tok))
```

The token opens note 1. From then on the answer to each note opens the next one.

### 3. Note 1: reversible VM with unknown opcodes

The traces are compound and the 20-byte register export is permuted. There are only 5040 ways to assign seven operations to seven opcodes, so try them all. The right assignment reproduces every trace up to one fixed permutation. Then undo the export on the target and run its program backwards.

```python
C = note['evidence'][0]['json']['compound_traces']
P = note['evidence'][1]['json']

def f(o, r, a, b):
    if o == 'XOR':
        r[a] ^= b
    elif o == 'ADD':
        r[a] = r[a] + b & 255
    elif o == 'ROL':
        b %= 8
        r[a] = (r[a] << b | r[a] >> 8 - b) & 255
    elif o == 'SWAP':
        r[a], r[b] = (r[b], r[a])
    elif o == 'MIX':
        r[a] = r[a] + r[b] & 255
    elif o == 'MUL':
        r[a] = r[a] * (b | 1) & 255
    else:
        r[a] ^= r[b]

def g(o, r, a, b):
    if o == 'ADD':
        r[a] = r[a] - b & 255
    elif o == 'ROL':
        f(o, r, a, -b % 8)
    elif o == 'MIX':
        r[a] = r[a] - r[b] & 255
    elif o == 'MUL':
        r[a] = r[a] * pow(b | 1, -1, 256) & 255
    else:
        f(o, r, a, b)
ops = sorted({i[0] for c in C for i in c['instructions']} | {i[0] for i in P['instructions']})
for p in itertools.permutations(['XOR', 'ADD', 'ROL', 'SWAP', 'MIX', 'MUL', 'XORMIX']):
    T = dict(zip(ops, p))
    cand = [set(range(20)) for _ in range(20)]
    ok = 1
    for c in C:
        r = list(bytes.fromhex(c['before']))
        try:
            for i in c['instructions']:
                f(T[i[0]], r, i[1], i[2])
        except IndexError:
            ok = 0
            break
        e = bytes.fromhex(c['exported_after'])
        if sorted(e) != sorted(r):
            ok = 0
            break
        for i in range(20):
            cand[i] &= {j for j in range(20) if r[j] == e[i]}
    if ok and all(cand):
        bus = [min(x) for x in cand]
        r = [0] * 20
        for i, x in enumerate(bytes.fromhex(P['exported_terminal'])):
            r[bus[i]] = x
        for i in reversed(P['instructions']):
            g(T[i[0]], r, i[1], i[2])
        a = bytes(r).hex() + '|' + ','.join(map(str, bus)) + '|' + ','.join((f'{o}:{T[o]}' for o in ops))
        note = json.loads(dec(2, a))
        break
```

### 4. Note 4: grid from noisy projections

A 6x6 grid with values 0 to 3 is described by its row and column totals and a set of masked sums, seven of them false. This is a mixed-integer program that minimises the number of violated measurements:

```python
import numpy as np
from scipy.optimize import milp, LinearConstraint, Bounds
t = note['evidence'][0]['json']
M = t['measurements']
A = np.array([m['mask'] for m in M])
y = np.array([m['reading'] for m in M])
m = len(M)
B = 300
R = np.zeros((12, 36 + m))
for r in range(6):
    R[r, 6 * r:6 * r + 6] = 1
    R[6 + r, [r + 6 * k for k in range(6)]] = 1
tot = t['row_totals'] + t['column_totals']
I = np.eye(m)
c = [LinearConstraint(R, tot, tot), LinearConstraint(np.hstack([A, -B * I]), -np.inf, y), LinearConstraint(np.hstack([A, B * I]), y, np.inf)]
r = milp(np.r_[np.zeros(36), np.ones(m)], constraints=c, integrality=np.ones(36 + m), bounds=Bounds(0, np.r_[np.full(36, 3), np.ones(m)]), options={'time_limit': 500})
g = np.rint(r.x[:36]).astype(int)
bad = [M[i]['id'] for i in range(m) if A[i] @ g != y[i]]
a = ''.join(map(str, g)) + '|' + ','.join(sorted(bad))
```

### 5. The rest of the notebook

| Note | Task |
|---|---|
| 1 | Reversible VM with unknown opcodes and a permuted register export; recover the initial state |
| 2 | Infer a Mealy machine from compound traces with some false outputs, then decode the input |
| 3 | Like note 1, with unknown field order and masks in the packed instructions |
| 4 | Rebuild a 6x6 grid from projections, seven of them false |
| 5 | Recover a 25-node network from neighbour sums |
| 6 | Fit an 8-bit permutation whose output bits are quadratic Boolean functions, then invert it |
| 7 | Match six operator tags to operations in a postfix calculator |
| 8 | Minimum-cost colouring of an interference graph with four channels |
| 9 | Invert a finite-state encoder with a known table |
| 10 | Recover a linear state update over F65537 and rewind it |
| 11 | Undo a list of integer updates `x[i] += c*x[j]^2` |
| 12 | Recover a 32-bit permutation and XOR mask |
| 13 | Recover affine maps over F65537 and rewind them |
| 14 | 16-bit reversible VM with seven unknown opcodes |
| 15 | VM whose opcodes compare two cells modulo 3, 5, 7 or 11 |
| 16 | Recover the initial state, clock shift and sensor gain of a fixed-point simulation |
| 17 | Separate a genuine linear model from a coherent false one across two instruments |
| 18 | Reversible cellular automaton with an unknown rule and export rotation |
| 19 | Minimum-cost parse tree |
| 20 | VM with reordered and masked instruction bytes and unknown opcodes |

For the VM puzzles, try the possible opcode assignments, keep one that reproduces all the traces, and run the main program backwards. Where calibration rows are damaged, keep the parameters that agree with the most rows. A wrong answer normally fails at the zlib step, and notes 9 to 15 and 20 also publish a hash of the answer.

Two notes are ambiguous about the answer format, so try both forms:

- Note 18: the export rotation can be given as 2 or as 45, the same shift counted in opposite directions on a 47-bit row.
- Note 19: each leaf of the parse tree can hold the terminal symbol or its position.

Note 21 is the flag.

## Flag

```
BYPASS_CTF{7h3_l47ch_k3p7_175_pr0m153}
```
