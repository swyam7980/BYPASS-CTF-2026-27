# The Brick Tax

Steganography, 150 points

## Challenge

Author: jasuskixd

A battered Firefly meme survived two faulty print passes in an abandoned supply depot. Only two registration marks survived the transfer. The group insists a single brick can solve every problem, but this copy preserves a meticulous wall survey.

**Flag format:** `BYPASS_CTF{...}`

fyi, these images are ai generated, we ran out of memes xD

## Files

| File | What it is |
|---|---|
| `The_Brick_Tax.png` | The meme, 2118x2118 pixels, with no extra PNG chunks or trailing data |
| `work/` | Analysis scripts (`a.py` to `x.py`) and intermediate results |

## Analysis

The data is in small differences between colour channels. Red minus green and blue minus green are each constant over 6x6 pixel blocks, which gives two 353x353 grids with four levels. These are the "two faulty print passes".

Neither grid means anything alone. The blue pass has been scrambled by an affine map modulo 353, which is prime. The "two registration marks" are cells with rare values in each grid, and they fix most of that map.

Combining the grids gives a wall of 100 bricks. Its data then leads through two sealed optimisation puzzles.

## Solution

| Step | Script | Result |
|---|---|---|
| Extract both grids, find the marks | `a.py`, `b.py`, `c.py` | `r.npy`, `b.npy`, two marks in each |
| Align the passes | `e.py` | `balign.npy` |
| Combine them | `f.py` | `v.npy`, a 10x10 wall of 24x24 tiles |
| Decode the tiles | `g.py`, `j.py` | `tiles2.pkl` |
| Assemble the wall | `k.py`, `l.py` | Wall order and a JSON document |
| Solve the domino tiling | `t.py` | `s2.json` |
| Solve the brick facings | `x.py` | `s3.bin`, the flag |

### 1. Align the two passes

The marks are at (68,5) and (68,347) in the red grid, and (301,73) and (199,279) in the blue grid. They determine the map along one axis. `e.py` tries all 353x353 options for the other axis and scores each by how strongly the two grids correlate. `f.py` then XORs the aligned grids.

### 2. Decode the bricks

Each tile may be rotated, mirrored and recoloured. Its four corner cells show the orientation and colour order. Each edge has a 15-bit Hamming codeword naming the seam it joins, and the 16x16 centre holds 64 bytes: a serial number, four edge costs and a piece of payload.

Some edges are damaged. `j.py` keeps every codeword within two bit errors, and `k.py` backtracks over the options until the seams match across the wall. The right wall is the one whose serial list hashes to the `wall_sha256` value in the decoded document (`840feb2a...`).

### 3. First seal: the domino tiling

The document asks for the cheapest way to cover all 100 bricks with dominoes, with exactly 24 vertical ones and two checksum conditions (seam sum 7 modulo 11, stamp sum 3 modulo 7). It gives the minimum cost as 340037.

`t.py` solves it with dynamic programming over the wall, tracking the vertical count and both checksums. The list of dominoes, written as compact JSON, is hashed to make the key:

```python
key=hashlib.sha256(mat.encode()).digest()
ks=b''.join(hmac.new(key,struct.pack('>I',i),hashlib.sha256).digest() for i in range(len(ct)//32+1))
pt=bytes(a^b for a,b in zip(ct,ks))
```

The decrypted, zlib-compressed record is saved as `s2.json`.

### 4. Second seal: the facings

`s2.json` asks for one bit per domino: 50 bits, exactly 25 ones, and `sum((i+1)*bit_i)` equal to 7 modulo 17. Weighted observations say which pairs should agree or differ, and the total disagreement must be as small as possible (at most 131).

`x.py` solves this as an integer linear program. The bit list opens the second seal in the same way as the first.

## Flag

```
BYPASS_CTF{0n3_p3bbl3_07h3r_w4y_70_v1c70ry}
```

## Verification and dead ends

Verified: `x.py` writes `s3.bin` only when the plaintext matches the SHA-256 stored in the record, and `s3.bin` contains the flag.

Dead ends seen in the scripts:

- `d.py` assumed the two passes differed by a rotation and scale. The general search in `e.py` replaced it.
- `i.py` required every edge code to be exact. The error-tolerant version in `j.py` and `k.py` was needed.
- `m.py`, `n.py`, `p.py` and `r.py` used the raw decoded number as the seam ID and looked for the stated cost of 340037. `u.py` compared that with using the number's position in the list of nine codes, and the final `t.py` uses the position.
- `w.py` tried simulated annealing on the last puzzle before `x.py` solved it exactly.
