# Salt Lake Cipher

Category: Cryptography. Points: 150.

## Challenge

In the final days of the Firefly hospital, a researcher concealed a confidential report inside an unusual laboratory notebook. The surviving pages contain mathematical observations that appear unrelated, yet each experiment was part of a deliberate sequence. The researcher never wrote the report openly, and the only way to uncover its contents is to understand the experiments they left behind.

## Files

- `Salt_Lake_Cipher.json`: the handout. It has one readable experiment, 44 sealed pages and a sealed archive.
- `work/common.py`: page decryption and shared algebra (null space, row reduction, Berlekamp-Welch).
- `work/s1.py` to `s44.py`: one solver per experiment. Answers are in `ans01.json` onwards and decrypted pages in `page02.json` to `page45.json`.
- `work/look.py`, `work/v.py`: viewers.
- `work/f1.py`, `f2.py`, `f3.py`: work on the recovered archive.
- `work/ac.py`: opens the archive entries and holds shared helpers.
- `work/a1.py` to `a18.py`: one solver per archive entry. Results are in `ac01.json` to `ac19.json`.

## Analysis

The notebook is a chain. Each experiment is a small algebra problem with a unique answer, and that answer is the key to the next page. The specifications are precise and say how many values are false, so the work is mostly standard finite-field algebra done 44 times.

The last page is a token for the sealed archive. The archive has a problem of its own and then a second chain of 18 puzzle pairs that ends in the flag.

## Solution

### Part 1: 44 experiments

The key is the SHA-256 of the previous result as compact JSON (`dec` in `common.py`):

```python
k=hashlib.sha256(json.dumps(result,separators=(',',':'),ensure_ascii=True).encode()).digest()
s=b''.join(hmac.new(k,n+i.to_bytes(4,'big'),hashlib.sha256).digest() for i in range(len(c)//32+1))
```

| Experiments | Subjects |
|---|---|
| 1 to 5 | common conjugator, common relabeling, composed polynomial, damaged Hermite tape, matrix spectrum from traces |
| 6 to 10 | signed residues, discrete logarithms, Sylvester equation, projective iteration, small elliptic curve |
| 11 to 15 | polynomial GCD, common subspace, rank-one perturbation, quadratic extension table, quotient ring |
| 16 to 20 | rational function with derivatives, projective plane map, formal inverse, matrix square root, multiset of sums |
| 21 to 25 | two-sided matrix action, cyclic subgroup witnesses, irreducible factors, coupled polynomials, symmetric functions |
| 26 to 30 | translated polynomial, divisor residue, matrix observers, weighted relabeling, affine sampler |
| 31 to 35 | projective equations, damaged evaluations, subset moments, circular convolution, sparse moments |
| 36 to 40 | linear dynamics, quadratic pair, dilated polynomial, interpolation functional, Sylvester matrix equation |
| 41 to 44 | symmetric transport, shuffled abscissas, pairwise sums, rank-one residual |

Two tools cover many of these. Linear conditions on an unknown go into a matrix and `nullspace` returns the solution. Polynomial tables with false values go through `bw`, the Berlekamp-Welch decoder.

Page 45 is a 64-character token. `s44.py` uses its SHA-256 to decrypt and inflate the sealed archive into `archive.json`.

### Part 2: the archive

The archive does not state its modulus. It gives rows `[a, b, c, r]` with `r = (a*b + c) mod p`, so every `a*b + c - r` is a multiple of `p`. `f1.py` takes pairwise GCDs, and the later scripts use `p = 65539`.

There are two streams of samples, and each sample holds the sum and product of two degree-9 polynomials at some point. The point and the values are disguised by unknown maps:

1. `f2.py` tests several map types against the calibration rows. `f3.py` uses affine maps for both columns.
2. `f3.py` undoes the maps and decodes the sum S and product P with Berlekamp-Welch, since some samples are wrong.
3. The two polynomials are `(S + D)/2` and `(S - D)/2`, where `D^2 = S^2 - 4P`. The script takes the polynomial square root.
4. The coefficients are packed as 16-bit values. The script tries the possible orders until the CRC32 of the packed message matches.

The message is the dispatch:

```
DISPATCH-7273EA76C863A0149C0EB719A07BD38D95FB37F7FB16FD30
```

### Part 3: 18 puzzle pairs

Each entry is XORed with a SHAKE256 stream keyed by the previous answers, joined by a newline, and then inflated:

```python
s=hashlib.shake_256(ARC['control']['domain'].encode()+seq.to_bytes(4,'big')+prev.encode()).digest(len(c))
```

| Entry | Puzzles |
|---|---|
| 1 | Composite Register; Sheared Codebook |
| 2 | Residue Chronicle; Two Half-Rounds |
| 3 | Unwritten Parities; Cipher Cages |
| 4 | Binary Lattice; Mixed Radix |
| 5 | Split Codeword; Adjacent Powers |
| 6 | Broken Telegraph: Lost Codebook; Root Register |
| 7 | Orphan Recurrence; Weighted Syntax |
| 8 | Unglossed Register; Parity-Coupled Permutation |
| 9 | Residue Mirror; Serial Operators |
| 10 | Sparse Quadratic Instrument; Fractional Press |
| 11 | Rotated Bit Bus; Parity Cathedral: Twin Choirs |
| 12 | Prism Matrix; Field of Mirrors |
| 13 | Numbered Shares; Exponent Ledger |
| 14 | Triangular Function; Projective Alphabet |
| 15 | Frozen Recurrence; Composite-Ring Cipher |
| 16 | Column Cipher; Interaction Ghost |
| 17 | Carry Cipher; Trellis Echo |
| 18 | Integer Lifts; Latent Channel |

Entry 19 is the flag.

## Flag

```
BYPASS_CTF{7h3_7ru7h_5urv1v35_7h3_f1r3}
```

## Verification and dead ends

Verified:

- Every page in part 1 has a published SHA-256. `submit` in `common.py` writes the next page only when the digest matches, so all 44 answers are confirmed.
- The archive entries are zlib streams, and a wrong key fails to inflate. All 19 entries were opened.
- `work/ac19.json` contains exactly the flag.

A small format question came up in experiment 44: `s44.py` tries the two vectors as a nested list first and as one flat list second. `f2.py` also tested Moebius, quadratic, cubic and other maps for the calibration columns, but the solution uses the affine ones.
