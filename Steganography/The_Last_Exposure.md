# The Last Exposure

**Category:** Steganography · **Points:** 100 · **Author:** 4N5H-007

**Flag:** `BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}`

## Challenge

> The camera never blinked. But something between its memories changed.

We get `footage.avi` (40 s, 480×270, 24 fps, raw 8-bit video), `frames.npy` (960 grayscale frames) and a short description.

## 1. First look

`frames.npy` has shape `(960, 270, 480)`. The rows are stored bottom-up, so each frame must be flipped vertically. I used the array for the analysis; after flipping, an ffmpeg grayscale decode of the AVI differs from it by at most 1 level.

The opening card gives the rules:

```
SAME CAP-ID = SAME EXPOSURE
CLOCK IS PLAYBACK TIME
START TAG: 9f07be62
ARCHIVE BLOCK COUNT: 05
TAG = SHA256(PREV|NN|DATA)[0:8]
NN = TWO DECIMAL DIGITS / UTF-8
EXACT DATA / NO ADDED SPACES
```

The closing card adds `EXPECTED END TAG: 61c61436` and `VERIFY THE COMPLETE CHAIN`.

## 2. Find the replayed exposures

Every frame has a `CAM 07 CAP nnnn` label and a clock. The clock is only playback time, so frames are grouped by the CAP label alone. Apart from the title and end cards, exactly **20 CAP-IDs appear twice**.

Two copies of one exposure should be identical outside the clock.

## 3. Diff each pair

Subtracting the first copy from the replay shows two kinds of change:

- `±202`: the clock digits, which are expected.
- `+4`: thousands of pixels, which are not.

Plotting only the `+4` pixels reveals a text record in every pair:

![Differences for all 20 replay pairs](replay_diffs.png)

Each record has the form `SEQ nn/05`, `PREV`, `NEXT`, `DATA`.

## 4. Reject the false records

All 20 records satisfy the hash rule, so checking hashes one at a time removes nothing. The decoys are internally valid. They have to be eliminated by linking `PREV` to `NEXT`, from the start tag through five blocks to the end tag.

Three complete five-block chains leave the start tag:

| End tag | Message | Verdict |
|---|---|---|
| `28aba32f` | `BYPASS_CTF{th3_w4rd_w4s_n3v3r_3mpty}` | decoy |
| `a769b943` | `BYPASS_CTF{th3_r3l4y_n3v3r_w3nt_d4rk}` | decoy |
| `61c61436` | `BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}` | **authentic** |

The other records are dead ends or orphans. The authentic chain is:

| SEQ | PREV | NEXT | DATA |
|---|---|---|---|
| 01 | `9f07be62` | `693a93d0` | `BYPASS_CTF{` |
| 02 | `693a93d0` | `84437af6` | `th3_c4m3r4_` |
| 03 | `84437af6` | `8238ab5a` | `n3v3r_` |
| 04 | `8238ab5a` | `d52a77bc` | `bl1nk3d` |
| 05 | `d52a77bc` | `61c61436` | `}` |

## Reproduce

```bash
pip install numpy pillow
python3 solve.py frames.npy
```

The script finds the pairs, writes `replay_diffs.png` and verifies the chains. The records in it were transcribed by eye from that image; the hash assertions catch transcription errors in `SEQ`, `PREV`, `NEXT` and `DATA`.

## Takeaways

- Compare frames that *should* be identical, not just neighbouring frames.
- A valid hash on a single record does not make it authentic. Verify the whole chain against both ends.

## Flag

```
BYPASS_CTF{th3_c4m3r4_n3v3r_bl1nk3d}
```