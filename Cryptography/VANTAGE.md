# VANTAGE

Cryptography, 200 points

## Challenge

Author: devjr

VANTAGE is our new in-house 128-bit block cipher: an 8-bit S-box for confusion, a GF(2^8) MDS diffusion layer, and a 10-round key schedule. We intercepted a single message; its 16-byte ASCII header ("vantage-markets:") is public. Recover the rest. Files: cipher.py (the spec) and output.txt (nonce + ciphertext).

Flag format: BYPASS_CTF{...}

## Files

| File | What it is |
|---|---|
| `cipher.py` | Full specification of the cipher and its counter mode |
| `output.txt` | Nonce and 76-byte ciphertext |
| `work/solve.py` | Solver |

## Analysis

VANTAGE looks like AES: substitution, MixColumns-style diffusion and a round key in each of 10 rounds. The weak part is the S-box:

```python
SBOX = [ _rotl8(gmul(x, 0x03), 1) for x in range(256) ]
```

Multiplying by a constant in GF(2^8) is linear over XOR, and so is rotating bits. The S-box is therefore linear too:

```
SBOX[a ^ b] == SBOX[a] ^ SBOX[b]
```

The diffusion layer is also linear, and round keys are only XORed in. The whole cipher collapses to

```
E_k(x) = L(x) ^ c(k)
```

where `L` is the same for every key and `c(k)` depends only on the key. XOR two encryptions under the same key and `c(k)` disappears:

```
E_k(x) ^ E_k(y) = L(x ^ y)
```

The message is encrypted in counter mode, and the first 16 bytes of plaintext are public. That reveals keystream block 0. Every other keystream block differs from it by a value that can be computed with any key.

## Solution

`work/solve.py` first checks the S-box property for all 65,536 pairs, then:

1. XORs the first ciphertext block with `vantage-markets:` to get the real keystream block 0.
2. Generates keystream blocks with an arbitrary key `k`.
3. Corrects each block by the difference between the real and arbitrary block 0.
4. XORs the result with the ciphertext.

```python
ks0 = x(ct[:16], b"vantage-markets:")
def solve(k):
    base = c.keystream_block(k, nonce, 0)
    return b"".join(x(ct[i:i+16], x(ks0, x(base, c.keystream_block(k, nonce, i//16)))) for i in range(0, len(ct), 16))
p = solve(bytes(16))
assert p == solve(os.urandom(16))
```

The original key is never recovered, and it is not needed.

## Flag

```
BYPASS_CTF{4ff1n3_c1ph3r_f4k3_sb0x_l1n34r_br34k_129_qu3r13s}
```

## Verification and dead ends

The solver asserts that an all-zero key and a random key give the same plaintext, which is what the analysis predicts. The 16-byte header plus the 60-character flag also accounts for all 76 bytes of ciphertext. The solver's printed output is not saved in the folder; the flag comes from the progress notes.

The flag mentions 129 queries, presumably the number of chosen plaintexts needed to recover an affine map on 128 bits. That was unnecessary here because the specification is public and one known block is enough.

No dead ends are recorded.
