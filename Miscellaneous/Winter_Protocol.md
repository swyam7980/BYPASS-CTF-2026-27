# Winter Protocol

Miscellaneous, 200 points

## Challenge

> An isolated settlement prepared a last evacuation plan before a brutal winter. Only a fragmented computational register survived.

Handout: `Winter_Protocol.txt`. No remote target.

## Analysis

The handout is 1.5 MB of text. Line 1 is a JSON object (`archive-record`, `budget`, `layers`, `glyphs`). Every other line is `sequence|base85 ciphertext`, 55 in total.

The `archive-record` sets out the format:

- Round `n` is base85-decoded, XORed with `SHAKE256("WP" || u32be(n) || previous)` and inflated with zlib.
- `previous` is the recovered dispatch for round 1, and after that the canonical answers of the previous round joined by LF, with no trailing LF.
- Each round is JSON with a `cases` array of two puzzle records. The terminal round is the flag.

The dispatch is a puzzle of its own. Start at node 0 and pick one edge `[prior, dest, cost, reward]` per chronological layer. Maximise the total reward with total cost at most 228, break ties by the lexicographically smallest node sequence, and read the destination glyph of each layer.

## Solution

### 1. Recover the dispatch

A dynamic program over `(node, cost)` keeps the best `(-reward, sequence)` for each state, layer by layer. The glyphs along the winning path give the dispatch.

`python dispatch.py Winter_Protocol.txt`

```python
import json, sys
L = open(sys.argv[1], encoding='utf-8').read().split('\n')
d = json.loads(L[0])
B = d['budget']
ls = d['layers']
st = {(0, 0): (0, ())}
for lay in ls:
    n = {}
    for (nd, c), (r, s) in st.items():
        for a, b, co, rw in lay:
            if a == nd and c + co <= B:
                v = (r - rw, s + (b,))
                k = (b, c + co)
                if k not in n or v < n[k]:
                    n[k] = v
    st = n
r, s = min(st.values())
g = d.get('glyphs')
print('ANSWER', ''.join((g[i][x] for i, x in enumerate(s))))
```

Result: `DISPATCH-F9079D285EC075D731C6DBD159CC7C484DFD95E70E09F47C`

### 2. Round framework

`lib.py` decrypts a round, checks each answer against the case's `answer_sha256` when it has one, and holds the shared maths: a modular linear solver, a Berlekamp-Welch decoder and a mixed-integer fit that minimises the number of violated rows.

```python
import json, base64, zlib, hashlib, sys
L = open('Winter_Protocol.txt', encoding='utf-8').read().split('\n')
C = {int(l.split('|', 1)[0]): l.split('|', 1)[1] for l in L[1:] if l}
DISP = 'DISPATCH-F9079D285EC075D731C6DBD159CC7C484DFD95E70E09F47C'

def dec(n, prev):
    c = base64.b85decode(C[n])
    k = hashlib.shake_256(b'WP' + n.to_bytes(4, 'big') + prev.encode()).digest(len(c))
    return zlib.decompress(bytes((a ^ b for a, b in zip(c, k)))).decode()

def cases(n):
    return json.load(open(f'r{n}.json', encoding='utf-8'))['cases']

def J(c):
    for q in c['observations']:
        if 'json' in q:
            return q['json']

def JJ(c):
    o = {}
    for q in c['observations']:
        if isinstance(q.get('json'), dict):
            o.update(q['json'])
    return o

def chk(c, a):
    h = None
    for q in c['observations']:
        if isinstance(q.get('json'), dict) and 'answer_sha256' in q['json']:
            h = q['json']['answer_sha256']
    ok = None if h is None else hashlib.sha256(a.encode()).hexdigest() == h
    print(c['record'], '=>', a[:300], ok)
    return ok

def save(n, ans):
    cs = cases(n)
    assert len(cs) == len(ans)
    r = [chk(c, a) for c, a in zip(cs, ans)]
    if False in r:
        print('BAD')
        sys.exit(1)
    open(f'a{n}.txt', 'w', encoding='utf-8', newline='').write('\n'.join(ans))

def solve_mod(A, b, p):
    n = len(A[0])
    M = [[x % p for x in r] + [y % p] for r, y in zip(A, b)]
    piv = []
    r = 0
    for c in range(n):
        k = next((i for i in range(r, len(M)) if M[i][c]), None)
        if k is None:
            continue
        M[r], M[k] = (M[k], M[r])
        iv = pow(M[r][c], -1, p)
        M[r] = [x * iv % p for x in M[r]]
        for i in range(len(M)):
            if i != r and M[i][c]:
                f = M[i][c]
                M[i] = [(x - f * y) % p for x, y in zip(M[i], M[r])]
        piv.append(c)
        r += 1
    for i in range(r, len(M)):
        if M[i][n]:
            return None
    x = [0] * n
    for i, c in enumerate(piv):
        x[c] = M[i][n]
    return x

def bw(X, Y, k, e, p):
    A = [[pow(x, i, p) for i in range(k + e)] + [-y * pow(x, i, p) % p for i in range(e)] for x, y in zip(X, Y)]
    s = solve_mod(A, [y * pow(x, e, p) % p for x, y in zip(X, Y)], p)
    if s is None:
        return None
    Q = s[:k + e]
    E = s[k + e:] + [1]
    q = [0] * k
    for i in range(k - 1, -1, -1):
        q[i] = Q[i + e]
        for j in range(e + 1):
            Q[i + j] = (Q[i + j] - q[i] * E[j]) % p
    return None if any(Q) else q

def robust(A, t, lo, hi, extra=(), tl=600):
    """min # violated rows of A x = t, integer x; returns x, badrows"""
    import numpy as np
    from scipy.optimize import milp, LinearConstraint, Bounds
    A = np.array(A, float)
    t = np.array(t, float)
    m, n = A.shape
    lo = np.broadcast_to(np.array(lo, float), (n,))
    hi = np.broadcast_to(np.array(hi, float), (n,))
    up = np.maximum(A * lo, A * hi).sum(1) - t + 1
    dn = t - np.minimum(A * lo, A * hi).sum(1) + 1
    cons = [LinearConstraint(np.c_[A, -np.diag(up)], -np.inf, t), LinearConstraint(np.c_[A, np.diag(dn)], t, np.inf)]
    for E, l, h in extra:
        cons.append(LinearConstraint(np.c_[E, np.zeros((len(E), m))], l, h))
    r = milp(np.r_[np.zeros(n), np.ones(m)], constraints=cons, integrality=np.ones(n + m), bounds=Bounds(np.r_[lo, np.zeros(m)], np.r_[hi, np.ones(m)]), options={'time_limit': tl})
    if r.x is None:
        print(r.message)
        return (None, None)
    x = np.round(r.x[:n]).astype(int)
    bad = [i for i in range(m) if round(A[i] @ x - t[i])]
    print('milp', r.message[:40], r.fun, len(bad))
    return ([int(v) for v in x], bad)
```

Record types repeat across rounds, so the solvers sit in a table keyed by record name. `solvers.py` starts with:

```python
from lib import *
import numpy as np, collections, itertools, heapq, random
SOL = {}

def reg(name):

    def d(f):
        SOL[name] = f
        return f
    return d
```

`run.py` handles one round. It decrypts round `n` with the previous answers, looks up a solver for each case and saves the answers. When a record type is new, it prints the specification.

```python
import json, sys
from lib import *
import solvers
n = int(sys.argv[1])
prev = DISP if n == 1 else open(f'a{n - 1}.txt', encoding='utf-8', newline='').read()
t = dec(n, prev)
open(f'r{n}.json', 'w', encoding='utf-8', newline='').write(t)
cs = cases(n)
ans = []
for c in cs:
    f = solvers.SOL.get(c['record'])
    if not f:
        print('NO SOLVER', c['record'], c['specification'])
        sys.exit(2)
    ans.append(f(c))
save(n, ans)
```

### 3. Solve rounds 1 to 54

Record types, grouped (most appear two or three times across the 54 rounds):

| Family | Records |
|---|---|
| Scheduling and routing | Road Time Audit, Factory Interlock, Violet Transit: Curfew Network, Blackout Timetable, Single-Pass Itinerary, Locked Circuit: Clockwork Labyrinth |
| Noisy linear algebra | Numbered Shares, Prism Matrix, Congruence Matrix, Composite Register, Root Register, Orphan Recurrence, Sparse Quadratic Instrument |
| Signal | Quiet Carrier: Overlapping Frames, Phantom Choir: Detuned Pilot, Spectrum Card, Black Pendulum: Phantom Clock, Interference Spectrum, Trellis Echo |
| Codes and text | Carry Cipher, Column Cipher, Cipher Cages, Split Codeword, Reordered Alphabet, Projective Alphabet, Scarred Inscription |
| Geometry and survey | Walking Survey, Perspective Survey, Anisotropic Survey, Oblique Datum, Fracture Plane, Line of Sight, Relative Datum |
| Ledgers | Copper Ledger: Split Settlement, Exponent Ledger, Sealed Cargo, Twofold Inventory, Threefold Budget |

A selection of the solvers follows, all of which go into `solvers.py`. The other record types are not covered here in detail.

Road Time Audit gives itineraries with total times, some of them false. It is an integer fit for the edge times that violates the fewest rows.

```python
@reg('Road Time Audit')
def road(c):
    o = J(c)
    E = [tuple(e) for e in o['edges']]
    ix = {}
    for i, (a, b) in enumerate(E):
        ix[a, b] = ix[b, a] = i
    I = o['itineraries']
    A = np.zeros((len(I), len(E)))
    for i, (p, _) in enumerate(I):
        for a, b in zip(p, p[1:]):
            A[i, ix[a, b]] += 1
    x, bad = robust(A, [t for _, t in I], 2, 41)
    return ','.join(map(str, x))
```

Numbered Shares is a Reed-Solomon decoding problem: 12 coefficients, up to 9 wrong shares, with the x-coordinates hidden behind a published polynomial label.

```python
@reg('Numbered Shares')
def shares(c):
    o = J(c)
    p = o['p']
    mp = {(x * x + 17 * x + 9) % p: x for x in range(1, 101)}
    X = [mp[s[0]] for s in o['shares']]
    return ','.join(map(str, bw(X, [s[2] for s in o['shares']], 12, 9, p)))
```

Orphan Recurrence gives the end of an order-9 linear recurrence mod 257. Solve for the coefficients, then run it backwards to the first nine terms.

```python
@reg('Orphan Recurrence')
def orphan(c):
    o = J(c)
    p = 257
    T = o['terminal']
    R = [T[i:i + 9] for i in range(len(T) - 9)]
    cf = solve_mod(R, [T[i + 9] for i in range(len(T) - 9)], p)
    s = T[:]
    while len(s) < 120:
        s.insert(0, (s[8] - sum((cf[i] * s[i - 1] for i in range(1, 9)))) * pow(cf[0], -1, p) % p)
    return ','.join(map(str, s[:9]))
```

Prism Matrix is an affine map over a prime field with shuffled output channels, some false samples and ciphertext feedback. The labels fix the channel order by majority vote, random 7-sample subsets find the matrix, and the inverse decrypts the blocks.

```python
@reg('Prism Matrix')
def prism(c):
    o = JJ(c)
    p = o['modulus']
    V = [collections.Counter() for _ in range(6)]
    for q in o['channel_labels']:
        for s in range(6):
            V[s][q['canonical'].index(q['exported'][s])] += 1
    pm = [v.most_common(1)[0][0] for v in V]

    def can(e):
        r = [0] * 6
        for s in range(6):
            r[pm[s]] = e[s]
        return r
    S = [(q['id'], q['stimulus'] + [1], can(q['exported'])) for q in o['samples']]
    random.seed(2)
    while 1:
        t = random.sample(S, 7)
        M = [solve_mod([q[1] for q in t], [q[2][j] for q in t], p) for j in range(6)]
        if any((m is None for m in M)):
            continue
        bad = [q[0] for q in S if any(((sum((x * y for x, y in zip(M[j], q[1]))) - q[2][j]) % p for j in range(6)))]
        if len(bad) <= o['sample_faults']:
            break
    pr = o['initial_feedback']
    out = ''
    for bl in o['blocks']:
        cc = can(bl)
        x = solve_mod([m[:6] for m in M], [cc[j] - M[j][6] for j in range(6)], p)
        out += ''.join((o['alphabet'][(u - v) % p] for u, v in zip(x, pr)))
        pr = cc
    assert zlib.crc32(out.encode()) == o['crc32']
    return out + '|' + ','.join(sorted(bad))
```

Violet Transit and Blackout Timetable are the same constrained shortest path problem, with timed gates, a colour change fee, two ordered checkpoints and a single-use permit. In Blackout Timetable, each gate's period, phase and span must first be fitted from noisy observations.

```python
def route(o, edges):
    out = collections.defaultdict(list)
    for e in edges:
        out[e[1]].append(e)
    full = sum((1 << q for q in {e[7] for e in edges}))
    c1, c2 = o['checkpoints']
    end = o['nodes'][-1]
    s0 = o['nodes'][0]
    Q = [(0, 0, (s0,), '', 0, 0, (s0, -1, 0, 0, 0))]
    lab = collections.defaultdict(list)
    best = None
    while Q:
        c, t, seq, v, en, ri, st = heapq.heappop(Q)
        if best and c > best[0]:
            break
        if any((l[0] <= c and l[1] <= t and (l[4] <= en) and (l[5] <= ri) and (l[0] < c or (l[2], l[3]) <= (seq, v)) for l in lab[st])):
            continue
        lab[st].append((c, t, seq, v, en, ri))
        nd, col, stage, used, mask = st
        if nd == end:
            if stage == 2 and used and (mask == full) and (best is None or (c, t, seq, v) < best):
                best = (c, t, seq, v)
            continue
        for id, u, x, toll, du, e2, r2, cc, gate in out[nd]:
            per, ph, sp = gate
            d = t
            while (d - ph) % per >= sp:
                d += 1
            nt = d + du
            if nt > o['deadline'] or en + e2 > o['energy'] or ri + r2 > o['risk']:
                continue
            fee = o['change_fee'] if col >= 0 and cc != col else 0
            s2 = 1 if stage == 0 and x == c1 else 2 if stage == 1 and x == c2 else stage
            opts = [(toll, v, used)]
            if stage >= 1 and (not used) and (cc == o['permit_color']):
                opts.append((max(0, toll - o['permit_discount']), id, 1))
            for tt, vv, uu in opts:
                heapq.heappush(Q, (c + tt + fee, nt, seq + (x,), vv, en + e2, ri + r2, (x, cc, s2, uu, mask | 1 << cc)))
    return '>'.join(best[2]) + f'|{best[3]}|{best[0]}|{best[1]}'

@reg('Violet Transit: Curfew Network')
def violet(c):
    o = J(c)
    return route(o, [tuple(e[:8]) + (tuple(e[8:11]),) for e in o['edges']])

@reg('Blackout Timetable')
def blackout(c):
    o = JJ(c)
    SC = {}
    for g in o['gates']:
        r = min(((sum((((t - ph) % p < s) != bool(v) for t, v in g['observations'])), p, ph, s) for p in range(o['period_range'][0], o['period_range'][1] + 1) for ph in range(p) for s in range(1, p)))
        SC[g['gate']] = r[1:]
    return ';'.join((f'{g}:%d,%d,%d' % SC[g] for g in sorted(SC))) + '|' + route(o, [tuple(e[:8]) + (SC[e[8]],) for e in o['edges']])
```

### 4. Read the flag

The answers to round 54 decrypt round 55, which is the flag.

## Flag

`BYPASS_CTF{winter_protocol_ab5a310c75cfd31b3c68c296e79018fb}`
