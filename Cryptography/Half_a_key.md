# Half a key

Cryptography | 150 points

## Challenge

A courier's keybox uses RSA-1024 to wrap a radio key. During a supply raid you recovered the public modulus, the public exponent, the wrapped key material, and a damaged copy of the private prime p -- the top bits survived, the bottom bits did not.

Factor the modulus, recover the key, and read what it protects.

Handout: leak.json

Flag format: `BYPASS_CTF{...}`

## Files

- `leak.json`: the RSA modulus `N`, the exponent `e = 65537`, `p_high_bits_known`, `unknown_bits = 200`, and a 45-byte `flag_ciphertext`.

## Analysis

`p` is a 512-bit prime and its low 200 bits have been zeroed. Coppersmith's method finds the missing part of a factor when a little over half of its bits are known. Here 312 of 512 bits are known, so the unknown part is well within range.

The description mentions wrapped key material, but the handout has none. The ciphertext is 45 bytes, much too short to be an RSA-1024 block, and the file does not name a cipher or a key derivation. That part had to be found by testing common constructions against the known flag prefix.

## Solution

### 1. Factor N

The script below implements the Howgrave-Graham form of the attack, including its own integer LLL.

1. Write `p = P + x`, where `P` is the leaked value and `|x| < 2^200`.
2. Build a lattice from the polynomials `N^(m-i) * f(x)^i` and `x^j * f(x)^m`, with `f(x) = P + x`.
3. Reduce it with LLL. A short vector gives a polynomial that has `x` as a root over the integers.
4. Factor that polynomial and keep a root that makes `p` divide `N`.

The parameters `m = 3, t = 3` (a 6x6 lattice) are enough.

```python
# usage: python factor.py leak.json factors.json
import sys, json
from gmpy2 import mpz
import sympy
d = json.load(open(sys.argv[1]))
N = mpz(d['N'])
P = mpz(d['p_high_bits_known'])
X = mpz(1) << d['unknown_bits']
print('bits', N.bit_length(), P.bit_length(), 'low bits zero', P % X == 0)

def lll(B):
    n = len(B)
    dot = lambda a, b: sum((x * y for x, y in zip(a, b)))
    D = [mpz(1)] + [mpz(0)] * n
    L = [[mpz(0)] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1):
            u = dot(B[i], B[j])
            for l in range(j):
                u = (D[l + 1] * u - L[i][l] * L[j][l]) // D[l]
            if j < i:
                L[i][j] = u
            else:
                D[i + 1] = u

    def red(i, j):
        if 2 * abs(L[i][j]) <= D[j + 1]:
            return
        q = (2 * L[i][j] + D[j + 1]) // (2 * D[j + 1])
        B[i] = [a - q * b for a, b in zip(B[i], B[j])]
        L[i][j] -= q * D[j + 1]
        for l in range(j):
            L[i][l] -= q * L[j][l]
    i = 1
    while i < n:
        red(i, i - 1)
        if 4 * (D[i + 1] * D[i - 1] + L[i][i - 1] ** 2) < 3 * D[i] ** 2:
            B[i], B[i - 1] = (B[i - 1], B[i])
            for j in range(i - 1):
                L[i][j], L[i - 1][j] = (L[i - 1][j], L[i][j])
            lam = L[i][i - 1]
            nb = (D[i - 1] * D[i + 1] + lam * lam) // D[i]
            for r in range(i + 1, n):
                t = L[r][i]
                L[r][i] = (D[i + 1] * L[r][i - 1] - lam * t) // D[i]
                L[r][i - 1] = (nb * t + lam * L[r][i]) // D[i + 1]
            D[i] = nb
            i = max(1, i - 1)
        else:
            for j in range(i - 2, -1, -1):
                red(i, j)
            i += 1
    return B

def mul(a, b):
    r = [mpz(0)] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            r[i + j] += x * y
    return r

def solve(m, t):
    n = m + t
    f = [P, mpz(1)]
    pw = [[mpz(1)]]
    for _ in range(m):
        pw.append(mul(pw[-1], f))
    rows = [[c * N ** (m - i) for c in pw[i]] for i in range(m)] + [[mpz(0)] * j + pw[m] for j in range(t)]
    B = lll([[(r[c] if c < len(r) else mpz(0)) * X ** c for c in range(n)] for r in rows])
    x = sympy.Symbol('x')
    for v in B[:2]:
        poly = sympy.Poly([int(v[c] // X ** c) for c in range(n)][::-1], x)
        for g, _ in poly.factor_list()[1]:
            if g.degree() == 1:
                a, b = map(int, g.all_coeffs())
                if b % a == 0:
                    p = P - b // a
                    if 1 < p < N and N % p == 0:
                        return p

for m, t in ((2, 2), (3, 3), (4, 4), (6, 6)):
    p = solve(m, t)
    print(m, t, p, flush=True)
    if p:
        break
else:
    sys.exit('no root')
q = N // p
assert p * q == N
print('q', q, 'primes', sympy.isprime(int(p)), sympy.isprime(int(q)))
json.dump({'p': int(p), 'q': int(q)}, open(sys.argv[2], 'w'))
```

`factors.json` holds the resulting `p` and `q`.

### 2. Find the cipher

The cipher was found by a search. It takes the RSA private values (`p`, `q`, `d`, `phi`, the CRT values and so on), encodes each in several ways, and tries them raw and hashed with AES modes, ChaCha20, Salsa20, RC4 and XOR keystreams. Any output that contains the flag prefix is a hit.

The match was:

- AES-128 in CTR mode, with no nonce and an initial counter of 0
- key = the first 16 bytes of `p`, written as 64 big-endian bytes

### 3. Decrypt

This script checks the factorisation against `N` and the leak, then decrypts:

```python
# usage: python solve.py leak.json factors.json
import sys, json
from Crypto.Cipher import AES
d = json.load(open(sys.argv[1]))
f = json.load(open(sys.argv[2]))
p = f['p']
assert p * f['q'] == d['N'] and p >> d['unknown_bits'] == d['p_high_bits_known'] >> d['unknown_bits']
pb = p.to_bytes(64, 'big')
ct = bytes.fromhex(d['flag_ciphertext'])
for z in (16, 24, 32):
    for lab, k in (('first', pb[:z]), ('last', pb[-z:])):
        print(lab, z, AES.new(k, AES.MODE_CTR, nonce=b'', initial_value=0).decrypt(ct))
```

It prints the result for the first and last 16, 24 and 32 bytes of `p`. The first-16 line is the flag.

## Flag

```
BYPASS_CTF{c0ppersm1th_sees_th3_h4lf_y0u_h1d}
```

## Verification and dead ends

Verified:

- `p * q == N`, and the top bits of `p` equal the leaked value. The decryption script asserts both.
- The decryption is readable for all 45 bytes and fits the flag format.

Found by search:

- The cipher and key derivation. The handout does not document them, so the readable plaintext is the only evidence for them.

The key is the first 16 bytes of `p`, and those bytes are inside the part that was leaked. The flag therefore decrypts from `p_high_bits_known` alone, and the factoring step turns out not to be needed.
