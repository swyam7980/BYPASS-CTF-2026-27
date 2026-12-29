# Aster Meridian

OSINT, 250 points

## Challenge

Author: jasuskixd

A Firefly surveyor vanished outside the quarantine zone. A weathered map is the only surviving record of her final journey.

**Flag format:** `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `Aster_Meridian.png` | The weathered map. Besides the picture it holds two `tEXt` chunks and 61 custom `aSTr` chunks |
| `work/` | Parsers, one solver per puzzle, the decrypted pages and the saved answers |

## Analysis

It is filed under OSINT, but everything needed is inside the PNG. The first text chunk, `field-record`, gives the geometry of the printed atlas (a 96x96 grid) and six 11x11 plates, plus a `range2` list of squared distances between plate pairs. It also says `"faults":1` and `"dispatch":"B32"`.

The second, `archive-record`, describes the 61 `aSTr` chunks:

```
"stream":"XOR SHAKE256(domain ASCII || sequence u32be || previous UTF-8); inflate zlib"
"domain":"AM"
"initial":"recovered dispatch"
"previous":"canonical record answers in printed order, joined by LF, no trailing LF"
"terminal":"UTF-8 flag"
```

So the map unlocks page 1, the answers on each page unlock the next page, and page 61 is the flag. A wrong answer gives a keystream that does not inflate, so every stage checks the one before it.

## Solution

### 1. Read the container

`work/a.py` lists the PNG chunks. `work/b.py` prints the two text records and the size of each `aSTr` payload.

### 2. Recover the dispatch from the map

`work/c.py` and `work/d.py` do this part.

1. Sample the 96x96 atlas and the six plates.
2. Search each plate against the atlas in all eight rotations and reflections, accepting near matches.
3. Pick the set of positions that agrees with the squared distances in `range2`.
4. Read the numbered labels on each plate, map each labelled cell back to the atlas, and take the atlas letter there.
5. Put the letters in label order, join plates A to F, and Base32-decode the result into `work/dispatch.bin`.

### 3. Walk the archive

`work/e.py` decrypts one page. The core of it is:

```python
k=hashlib.shake_256(b'AM'+struct.pack('>I',n)+prev).digest(len(c[n]))
x=bytes(p^q for p,q in zip(c[n],k))
o=zlib.decompress(x)
```

For page 1, `prev` is `dispatch.bin`. After that it is the previous `work/ansNN.txt`.

Each page has two puzzles with JSON data attached. Pages 1 to 36 hold 72 different puzzles, solved by `work/p1.py` to `work/p36.py`. A sample of what they ask for:

| Page | Puzzles |
|---|---|
| 1 | Interference Spectrum (minimum-cost graph colouring), State Bus (inverting a state machine) |
| 2 | Mosaic of Salt (jigsaw), Polyform Foundry |
| 3 | Rotated Bit Bus (bit permutation and mask), Drift Register (clock calibration) |
| 5 | Sable Grammar (learning an invented language from examples), Drifted Public Clocks |
| 21 | Residue Mirror (Chinese remainder theorem), Erased Stripes |
| 28 | Cold Constellation (star-plate matching), Anonymous Scans |
| 33 | Blackout Timetable, Violet Transit (constrained routing, `work/route.py`) |
| 36 | Unglossed Register (compound lexicon), Fracture Plane |

Pages 37 to 60 reuse 48 of those puzzle types with new data. `work/auto.py` matches each title to the earlier page, runs that page's solver on the new data, and tests whether the answers decrypt the next page. `work/loop.sh` repeats this up to page 60.

### 4. Read the last page

The answers in `work/ans60.txt` decrypt page 61, saved as `work/pages/61.html`. It contains only the flag.

## Flag

```
BYPASS_CTF{aster_meridian_4736c9080580fed527069271c3a36b3f}
```

## Verification and dead ends

Verified: all 61 decrypted pages are in `work/pages`, and each depends on the answers before it. The flag is the literal content of page 61. Some puzzles also carry an `answer_sha256`, which `chk` in `work/lib.py` compares.

The folder does not record any wrong turns. A few pages needed separate scripts for their two puzzles (`p5a.py` and `p5b.py`, `p7.py` and `p7b.py`, `p22.py` and `p22b.py`).
