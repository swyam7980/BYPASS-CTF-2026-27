# Forbidden Signal

Cryptography | 150 points

## Challenge

The checkpoint's radio authenticator signs every patrol log with AES-GCM. Every transmission from this post uses the exact same nonce. You intercepted two signed patrol logs sent under that nonce. You do not have the key.

Forge a valid authentication tag for the transmission in target_aad / target_ct (given in the handout).

Handout: transmissions.json

Flag format: `BYPASS_CTF{...}`

## Files

- `transmissions.json`: a nonce, two ciphertext and tag pairs with empty AAD, and the target AAD and ciphertext.

The handout was replaced during the event. The earlier version had different values, so both results are listed below.

## Analysis

This is the AES-GCM nonce reuse problem known as the forbidden attack. A GCM tag is

```
T = GHASH_H(AAD, C) ^ E_K(J0)
```

`H` depends only on the key and `E_K(J0)` depends only on the key and nonce. When two messages share a nonce, XORing their tags cancels `E_K(J0)` and leaves a polynomial equation in `H`.

Here both messages are one block long with empty AAD, so with `L` as the length block:

```
T = C*H^2 + L*H + E_K(J0)
```

The two length blocks are equal, so the `L*H` term cancels as well. That leaves a single `H^2` term. Squaring is a bijection in GF(2^128), so `H` has exactly one possible value and there are no false roots to sort through.

## Solution

The script does the following:

1. Compute `H^2 = (T1 ^ T2) / (C1 ^ C2)` in GF(2^128).
2. Take the square root by raising to the power `2^127`.
3. Recover the mask `S = E_K(J0) = T1 ^ GHASH(C1)`.
4. Forge the target tag as `S ^ GHASH(target_aad, target_ct)`.

```python
# usage: python solve.py transmissions.json
import json, sys
d = json.load(open(sys.argv[1]))
b = lambda k: bytes.fromhex(d[k])
R = 0xe1 << 120

def mul(x, y):
    z = 0
    for i in range(127, -1, -1):
        if x >> i & 1:
            z ^= y
        y = y >> 1 ^ (R if y & 1 else 0)
    return z

def pw(x, n):
    r = 1 << 127
    while n:
        if n & 1:
            r = mul(r, x)
        x = mul(x, x)
        n >>= 1
    return r

I = lambda v: int.from_bytes(v, 'big')
pad = lambda v: v + bytes(-len(v) % 16)

def ghash(h, a, c):
    m = pad(a) + pad(c) + (len(a) * 8).to_bytes(8, 'big') + (len(c) * 8).to_bytes(8, 'big')
    y = 0
    for i in range(0, len(m), 16):
        y = mul(y ^ I(m[i:i + 16]), h)
    return y

assert ghash(0x66e94bd4ef8a2c3b884cfa59ca342b2e, b'', bytes.fromhex('0388dace60b6a392f328c2b971b2fe78')) == 0xf38cbb1ad69223dcc3457ae5b6b0f885
c1, c2, t1, t2 = map(b, ('ct1', 'ct2', 'tag1', 'tag2'))
assert len(c1) == len(c2) == 16 and (not b('aad1')) and (not b('aad2'))
H2 = mul(I(t1) ^ I(t2), pw(I(c1) ^ I(c2), 2 ** 128 - 2))
H = pw(H2, 2 ** 127)
S = I(t1) ^ ghash(H, b'', c1)
assert S ^ ghash(H, b'', c2) == I(t2) and mul(H, H) == H2
T = S ^ ghash(H, b('target_aad'), b('target_ct'))
print('aad', b('target_aad'), 'ct', b('target_ct'), len(b('target_ct')))
for n, v in (('H', H), ('S', S), ('tag', T)):
    print(n, '%032x' % v, v.to_bytes(16, 'big'))
```

Results for each version of the handout:

| Handout | Nonce | Standard GCM tag |
|---|---|---|
| earlier version | `9c587ac47e11e70ee0f38504` | `0aa2e336aa4df76d090baf2f40a04217` |
| current version | `9b923edfaf5abc4ebfcdbe5e` | `053407e2800721e405e47803e978b8a6` |

For the earlier version, `H = d77557ce278f1a8971456e3690be945f` and `S = 91c38c6d602ed8e22c704331d983c786`.

## Flag

The accepted flag is not confirmed here. The tag from the earlier handout was rejected by the platform. The value below is the standard AES-GCM tag for the current handout and is very likely the accepted one, but that was not recorded.

```
BYPASS_CTF{053407e2800721e405e47803e978b8a6}
```

## Verification and dead ends

Verified:

- The GHASH code reproduces a value from the GCM specification (test case 2).
- The recovered `H` and `S` reproduce the second intercepted tag, which was not used to derive `S`.
- The tag formula was also compared with the `cryptography` library on random data.

Inferred:

- The flag body is the tag in lowercase hex. The handout does not state the format.

Dead ends:

- The tag from the old handout was rejected.
- Tags were also generated under non-standard conventions: other length-block encodings, swapped AAD and ciphertext, hex text used as raw input, and reversed bit order. None of them is known to have been accepted.
- Testing keys derived from words in the challenge theme gave no recorded hit.
