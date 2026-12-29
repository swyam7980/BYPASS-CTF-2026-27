# PALIMPSEST

Cryptography | 150 points

## Challenge

Author: devjr

An old field cipher machine turned up in an archive, with a stack of its traffic. The wiring diagram survived, but the page describing how the wheels advance between keypresses is gone. Reconstruct the missing mechanism from the surviving traffic, decrypt the final message, and recover the key. The attached files hold the public machine, calibration traces, sample messages, target and encrypted flag.

Handout: palimpsest.zip

Flag format: `BYPASS_CTF{...}`

## Files

`palimpsest.zip` contains:

- `README.md`: the machine's documentation, without the stepping rule
- `machine.json`: wiring, inverse wiring, wheel tree, engage sets and letter path
- `short_records.json`: 14 short traces with the windows after every keypress
- `samples.json`: 7 longer messages with the windows only at the end of each word
- `final.json`: start windows and ciphertext of the target message
- `flag.enc`: the flag under AES-256-GCM

## Analysis

The machine has 10 wheels linked in a rooted tree. The encryption of one letter is fully documented. The missing part is how the windows change between keypresses.

The final message is random code groups, so a nearly correct rule gives no readable hint. The GCM key is a hash of the final plaintext and the final windows, so the rule must be exact.

The windows do not describe the whole state. The machine also remembers two hidden things:

- a direction, +1 or -1, for each wheel. All are +1 at the start of a message.
- the "quill", which is the last wheel visited. It is wheel 7 at the start of a message.

## Solution

### 1. Recover the stepping rule

The rule was found by beam-searching the windows after each key in `samples.json`, using the ciphertext and the word-end windows as constraints. The walk, flip and start rules were then mined from those windows. The mining scripts are not covered here. The `press()` function below implements the resulting rule, and the full check against the traffic in step 2 confirms it.

After a letter `x` is encrypted with the current windows, the machine walks the tree:

1. The start wheel is `(x + window[quill]) % 10`, where `x` is the plaintext letter.
2. The visited wheel `u` steps by its direction.
3. If `u` was reached from wheel `f` and `window[f] > window[u]` after both have stepped, the direction of `u` flips. The start wheel never flips.
4. If `window[u]` is in `engage[u]`, the walk goes to the parent. Otherwise it goes to a child: the first if the direction of `u` is +1, the second if it is -1. An only child is always taken.
5. The walk stops at a missing wheel or one already visited. The last wheel visited is the new quill.

The machine as code, with `enc` and `dec` for one letter and `press` for the stepping:

```python
# sim.py
import json, sys
W = sys.argv[1]
m = json.load(open(W + '/machine.json'))
short = json.load(open(W + '/short_records.json'))['records']
samples = json.load(open(W + '/samples.json'))['messages']
E = [set(e) for e in m['engage']]
par = m['linkage']['parent']
ch = [[w for w in range(10) if par[w] == u] for u in range(10)]

def enc(x, p):
    for w in m['letter_path']:
        x = (m['wiring'][w][(x + p[w]) % 26] - p[w]) % 26
    return x

def dec(x, p):
    for w in reversed(m['letter_path']):
        x = (m['wiring_inverse'][w][(x + p[w]) % 26] - p[w]) % 26
    return x

VISFLIP = False

def press(p, d, s):
    p = list(p)
    d = list(d)
    vis = set()
    u = s
    f = None
    path = []
    while True:
        p[u] = (p[u] + d[u]) % 26
        vis.add(u)
        path.append(u)
        if f is not None and p[f] > p[u]:
            d[u] = -d[u]
        if p[u] in E[u]:
            n = par[u]
        elif ch[u]:
            n = ch[u][0] if len(ch[u]) == 1 or d[u] > 0 else ch[u][1]
        else:
            n = -1
        if n < 0 or n in vis:
            break
        f = u
        u = n
    return tuple(p), tuple(d), path
```

### 2. Decrypt the final message

The solver checks the rule against all the known traffic, decrypts `final.json`, then opens `flag.enc`. Its argument is the directory with the unpacked handout.

```python
# usage: python solve.py <handout directory>
import json, hashlib, base64
from sim import *
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
A = lambda s: [ord(c) - 65 for c in s]

def run(start, text, decrypt=False):
    p, d, last = (tuple(start), (1,) * 10, 7)
    out = []
    wins = []
    for v in A(text):
        r = dec(v, p) if decrypt else enc(v, p)
        x = r if decrypt else v
        out.append(r)
        p, d, path = press(p, d, (x + p[last]) % 10)
        last = path[-1]
        wins.append(p)
    return (''.join((chr(65 + o) for o in out)), wins)

ok = True
for M in short + samples:
    c, w = run(M['start_windows'], M['plaintext'])
    g = c == M['ciphertext']
    if 'word_lengths' in M:
        t = 0
        for L, e in zip(M['word_lengths'], M['word_end_windows']):
            t += L
            g &= w[t - 1] == tuple(e)
    else:
        g &= [list(a) for a in w] == M['windows_after_each_press']
    print(M['id'], g, end='; ')
    ok &= g
print('\nall ok', ok)
F = json.load(open(W + '/final.json'))
pt, w = run(F['start_windows'], F['ciphertext'], True)
assert run(F['start_windows'], pt)[0] == F['ciphertext']
print(pt, w[-1])
key = hashlib.sha256(b'PALIMPSEST-v1|' + pt.encode() + b'|' + ','.join(map(str, w[-1])).encode()).digest()
f = json.load(open(W + '/flag.enc'))
b = lambda k: base64.b64decode(f[k])
print(AESGCM(key).decrypt(b('nonce_b64'), b('ciphertext_b64') + b('tag_b64'), None))
```

Output for the final message:

```
plaintext    WBRBCZARZGIIEJVULRSXDDFPSNKEJYGXLKRGODGNBVJFIZPH
end windows  10,14,17,14,6,25,9,15,4,17
```

### 3. Open flag.enc

The key derivation is given in the README. It is the SHA-256 of `PALIMPSEST-v1|<plaintext>|<end windows joined by commas>`. The last lines of the solver build the key and decrypt `flag.enc` with AES-GCM.

## Flag

```
BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}
```

## Verification and dead ends

Verified:

- All 14 short records and all 7 samples are reproduced exactly, both ciphertext and windows.
- Re-encrypting the recovered plaintext gives the final ciphertext.
- The AES-GCM tag verifies, which confirms the plaintext and the end windows together.

Dead end: a variant that also flips a wheel when the walk is blocked by one already visited. It is not part of the final rule.
