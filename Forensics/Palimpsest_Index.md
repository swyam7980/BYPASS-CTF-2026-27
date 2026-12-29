# Palimpsest Index

Forensics, 250 points

## Challenge

> A recovered FEDRA archive holds the last surviving account of a quarantine zone's mysterious collapse.

Handout: `Palimpsest_Index.img`. No remote target.

## Files

- `Palimpsest_Index.img` (2.35 MB, 4599 sectors of 512 bytes). It begins with `PALM2`, a 32-byte head hash and a plain-text layout note, followed by `CLK2`, `HIX2`, `PLF2` and `PLX4` sectors mixed with damaged ones.
- `work/scan.py`: census of the magics, sector alignment and CRC-valid sizes (`scan.txt`).
- `work/solve.py`: follows the HIX2 chain to the dispatch (`out.bin`).
- `work/lib.py`: PLX4 stage reassembly and decryption (`open_stage`), `load(s)`, and `commit(s, answers)`, which only saves after the next stage decrypts.
- `work/pre.py`, `work/lb2.py`: shared helpers (modular solvers, interpolation, robust fitting, job shop and others).
- `work/s1.py` ... `work/s43.py` (plus `s18a`, `s18n`, `s25b`): per-stage solvers.
- `work/auto.py`: replays an earlier solver whenever a puzzle type comes back with new data.
- `work/final.py`: checks the whole chain again and writes `work/flag.txt`.
- `work/answers.json`: all 61 accepted answers, keyed `"0"` (dispatch) to `"60"`. `work/st/`: decrypted evidence for each stage.
- `work/js.c`, `work/qap.c`: small C branch-and-bound searches, a job shop (called from `s20.py`) and a quadratic assignment (called from `s11.py`).

## Analysis

The layout note in the first sector gives the outer format:

```
CLK2 medium:u8 reference:u32 local:u32
HIX2 seq:u16 tick:u32 id:8 prev:32 sha256:32
PLF2 medium:u8 local:u32 fragment:16
digest=SHA256(seq|tick|id|prev|payload); payload=(A|B) XOR prev
D,index:u8,size:u8,data; N=notation; stream=zlib
```

So the dispatch is protected by a hash chain. Each `HIX2` entry points to its predecessor, and its 32-byte payload is two 16-byte `PLF2` fragments (one from each medium) XORed with `prev`. The head of the chain is the hash in the `PALM2` header.

A JSON record inside the image describes the second layer. There are 61 `PLX4` stages, each `XOR SHAKE256("PI" || u32be(n) || previous)` and then zlib, and each holds a `PLR4` container with two puzzle records and their evidence files. `previous` is the dispatch for stage 1, and after that the canonical answers of the previous stage joined by LF. Stage 61 is the flag.

The main difficulty is volume. There are 60 stages of two puzzles, and about 45 different puzzle families come back with fresh parameters (for example Affine Transport at stages 8 and 40, Causal Order at 24 and 38, Projection Calc at 25 and 42).

## Solution

1. **Dispatch** (`solve.py`). Read every CRC-valid record, group `HIX2` by sequence, follow the chain from the header hash through `prev`, and for each link try every pairing of a medium-0 and a medium-1 fragment until `SHA256(seq|tick|id|prev|q)` matches. Join the `D` payloads by index and inflate. That gives `DISPATCH-DA1A39E06F54B507FA8DF85514F6775DDE6CC6230B467659`, stored as answer `"0"`.
2. **Stages 1 to 43** were solved with one script each (`sN.py` calls `load(N)`, solves both records, then `commit(N, [A, B])`). A few stages needed several tries (`s18a.py`, `s18n.py`, `s25b.py`), and stages 11 and 20 call the compiled C helpers.
3. **Stages 44 to 60** reuse puzzle types seen earlier. `auto.py` maps each record name to the earlier script that solved it, runs that script on the new record in a subprocess with a timeout, and commits the stage if both answers come back. The last stage's parts were collected in `part0.json` / `part1.json`.
4. **Final check** (`final.py`). Open stages 1 to 60 again from the saved answers, decrypt stage 61, confirm that the zlib stream ends cleanly, and write `flag.txt`.

The puzzle families, grouped roughly:

| Kind | Examples |
|---|---|
| Combinatorial optimisation | Factory Interlock (job shop), Coupled Placement, Mutual Preference, Threefold Budget, Single-Pass Itinerary, Violet Transit: Curfew Network |
| Linear algebra with noise | Affine Transport, Latent Channel, Numbered Shares, Binary Lattice, Congruence Matrix, Nonlinear Parity |
| Signal and image recovery | Calibration Film, Serpentine Film, Erased Stripes, Mosaic of Salt, Ivory Mosaic, Interference Spectrum, Phase Mesh |
| Text and codes | Column Cipher, Reordered Alphabet, Sheared Codebook, Textile Codec, Scarred Inscription, Sable Grammar |
| Geometry | Perspective Survey (homography), Projection Calc, Relative Datum, Trajectory Forge |

## Flag

`BYPASS_CTF{palimpsest_index_3728eedc6adafdd0ff6359cb547e105e}`

## Verification and dead ends

- Verified: `work/flag.txt` holds the flag. Decrypting stage 61 with answer `"60"` from `answers.json` gives the same string, and `final.py` reopens every earlier stage from the saved answers before writing it.
- `PROGRESS.md` still lists this challenge as unsolved ("24 of 61 stages", with stage 25 puzzle 2 timing out in z3). That entry is older than the work in the folder, which now runs to stage 61. The `PROGRESS.md` notes list `BYPASS_CTF{the_quill_remembers_which_way_it_last_turned}` under "PALIMPSEST", but nothing in this folder produces that string, so this writeup does not use it.
- Stage 25 (Perspective Survey plus Projection Calc) was the sticking point: the z3 grid model in `s25.py` timed out. `s25b.py` replaces z3 with modular linear algebra (p = 1000003) for the second record. The folder does not say which run committed the stage, but `s25b.py` is the version without the z3 timeout.
- `CLK2` clock records are parsed in `solve.py` but are not needed for the chain.
