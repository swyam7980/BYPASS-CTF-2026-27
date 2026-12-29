# tweaked

Reverse Engineering, 200 points

## Challenge

Author: devjr

A cracked licensing server left one binary behind. It validates keys with what the vendor swears is industry-standard crypto — symbols and all. One binary, one flag: recover the key it actually accepts. Don't trust everything you see.

Flag format: BYPASS_CTF{...}

## Files

| File | What it is |
|---|---|
| `tweaked` | 64-bit Linux executable, with symbols |
| `work/solve.py` | Static solver that reads the tables straight from the file |

## Analysis

The symbols are bait. A function called `verify_license` XORs a 44-byte input with one table (`DKEY`) and compares it with another (`DCT`). Solving it gives a readable string, but the string is a decoy.

`main` guards the call with `(x*x - x) & 1`. That is 0 for every integer, so the call never happens.

The real check is inline in `main`. The input must be 50 characters long, and each one goes through this:

```
rol8(SBOX[c] + K1[i], R[i]) ^ K2[i] == TGT[i]
```

All five tables are stored encrypted and unpacked before `main` by a constructor named `boot`. It calls `ptrace` and picks a one-byte XOR mask from the result:

| `ptrace` result | Mask |
|---|---|
| Succeeds (no debugger) | `0x3c` |
| Returns -1 (being traced) | `0xc3` |

Under a debugger the tables decode to the wrong values, and even the correct key is rejected.

## Solution

`work/solve.py` works from the file alone, so the anti-debug check never runs.

| Table | File offset | Length |
|---|---|---|
| Decoy ciphertext, decoy key | `0x2060`, `0x20a0` | 44 each |
| Target | `0x20e0` | 50 |
| Rotations | `0x2120` | 50 |
| K2 | `0x2160` | 50 |
| K1 | `0x21a0` | 50 |
| S-box | `0x21e0` | 256 |

For each mask it decodes the tables and tries all 256 byte values at each position:

```python
for k in(0x3c,0xc3):
    S,K1,K2,R,T=[bytes(b^k for b in g(a,n)) for a,n in((0x21e0,256),(0x21a0,50),(0x2160,50),(0x2120,50),(0x20e0,50))]
    c=[[x for x in range(256) if rol((S[x]+K1[i])&255,R[i]&31)^K2[i]==T[i]] for i in range(50)]
```

Each position is independent, so this takes 256 tries per character. The S-box is a permutation, which leaves exactly one answer for each position. With mask `0x3c`, those characters spell the flag.

## Flag

```
BYPASS_CTF{tw34k3d_sb0x_n0t_4es_tr4c3_m3_1f_u_c4n}
```

## Verification and dead ends

The flag is 50 characters long, which matches the length check in `main`. The solver's printed output is not saved in the folder; both strings here come from the progress notes. Nothing in the folder shows the binary being run with the final key.

Decoy: solving `verify_license` gives a 44-character string in the normal flag format, with this inside the braces:

```
d3c0y_v3r1f13r_n0t_th3_r34l_fl4g
```
