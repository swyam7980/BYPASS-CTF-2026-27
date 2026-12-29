# number station

Cryptography | 200 points

## Challenge

An old transmitter still broadcasts on a dead frequency. Every cycle it repeats a modulus, a generator, and a public value from a Diffie-Hellman exchange nobody ever finished, plus a burst of static. Whoever set up that beacon never rotated the modulus. Whoever picked it never checked what it was made of.

Find the private value behind the public one. The static decodes with it.

Handout: beacon.json

Flag format: `BYPASS_CTF{...}`

## Files

- `beacon.json`: the modulus `p`, the generator `g = 2`, the public value `A`, and a 48-byte `flag_ciphertext`.

## Analysis

The task is a discrete logarithm: find `x` with `2^x = A (mod p)`. The modulus is a 525-bit prime, which would be out of reach for a well-chosen `p`.

The description hints that nobody checked what the modulus "was made of". For a prime modulus, the number that matters is `p - 1`, the order of the group. Factoring it with `sympy.factorint(p-1, limit=1<<22)` gives:

```
p - 1 = 2 * (16 primes of at most 34 bits)
```

A fully smooth group order makes Pohlig-Hellman practical. The large logarithm splits into 17 small ones, and the largest needs a table of only about 2^17 entries.

## Solution

### 1. Find the private value

For each prime factor `q` of `p - 1`, the script:

1. Raises `g` and `A` to the power `(p-1)/q`, which moves the problem into a subgroup of order `q`.
2. Solves the small logarithm there with baby-step giant-step.

The Chinese remainder theorem combines the residues into `x`.

### 2. Decrypt the static

The handout does not say how `x` turns into a key. A search over several encodings of `x`, common hashes, and AES modes or hash keystreams, looking for the flag prefix, gave this match:

- key = the first 16 bytes of `SHA-256(x)`, with `x` as big-endian bytes
- AES-128 in CTR mode, with the counter starting at zero

### Solver

This is the logarithm code with only the matching key derivation kept:

```python
# usage: python solve.py beacon.json
import json, sys, hashlib
from math import isqrt
from sympy import factorint
from sympy.ntheory.modular import crt
from Crypto.Cipher import AES
d = json.load(open(sys.argv[1]))
p, g, A = (d['p'], d['g'], d['A'])
ct = bytes.fromhex(d['flag_ciphertext'])

def bsgs(g, h, q):
    m = isqrt(q) + 1
    t = {}
    e = 1
    for j in range(m):
        t.setdefault(e, j)
        e = e * g % p
    s = pow(g, -m, p)
    for i in range(m + 1):
        if h in t:
            return (i * m + t[h]) % q
        h = h * s % p
    raise ValueError('no log')

N = 1
rs = []
qs = []
for q in factorint(p - 1, limit=1 << 22):
    c = (p - 1) // q
    gg = pow(g, c, p)
    if gg == 1:
        print('g lacks order factor', q)
        assert pow(A, c, p) == 1
        continue
    rs.append(bsgs(gg, pow(A, c, p), q))
    qs.append(q)
    N *= q
x = int(crt(qs, rs)[0])
assert pow(g, x, p) == A
print('x', x, x.bit_length(), 'order bits', N.bit_length())
cands = [x + k * N for k in range((p - 1) // N)]
for x in cands:
    b = x.to_bytes((x.bit_length() + 7) // 8, 'big')
    K = hashlib.sha256(b).digest()[:16]
    o = AES.new(K, AES.MODE_CTR, nonce=bytes(8)).decrypt(ct)
    if b'BYPASS' in o:
        print(o)
```

## Flag

```
BYPASS_CTF{sm00th_ord3rs_sp1ll_th3_wh0le_s3cr3t}
```

## Verification

Verified:

- The script asserts `pow(g, x, p) == A`, so the private value is correct regardless of the decryption step.
- The 48-byte plaintext is readable and fits the flag format.

Found by search:

- The key derivation and cipher mode. They are not documented in the handout, and the readable plaintext is the evidence for them.

If `g` did not generate the whole group, `x` would only be known modulo a smaller number. The script allows for this by testing every possible value.

