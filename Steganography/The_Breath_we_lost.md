# The Breath we lost

Steganography, 100 points

## Challenge

Author: 4N5H-007

The quarantine ward was abandoned before its final patients could be evacuated. Four radiographs remained in the archive, alongside an unfamiliar transmission.

The last researcher left behind a note:

*"The vocabulary is not on any single plate. Ignore what the eye can see. Even the smallest traces can cancel one another out."*

The surviving transmission reads:

**bat yak pin ape sun sun rut cup tin fin den elm net dew urn rag elm rut ash net dew rut sap urn rag vet ivy vet elm lid**

Recover the missing vocabulary and decipher the transmission.

**Flag format:** `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `The_Breath_We_Lost.zip` | The handout |
| `extracted/Patient_01.png` to `Patient_04.png` | Four radiographs |
| `extracted/SHA256SUMS.txt` | Hashes for the images and a `README.md` (the README is not in the extracted folder) |

## Analysis

The transmission is a list of three-letter words, one per character, so a lookup table is missing. The researcher's note says where it is:

- "not on any single plate" means the four images have to be combined.
- "Ignore what the eye can see" points at the low bits.
- "the smallest traces can cancel one another out" describes XOR.

XOR the least significant bits of all four images and the noise cancels, leaving the hidden picture.

## Solution

`work/a.py` checks the PNG chunks, XORs the four images and saves the three lowest bit planes. `work/b.py` keeps only the lowest bit of each colour channel:

```python
A=[np.array(Image.open(f"{x}/Patient_0{i}.png")) for i in range(1,5)]
X=(A[0]^A[1]^A[2]^A[3])&1
Image.fromarray(X*255).save(f"{w}/lsb_rgb.png")
```

`work/lsb_rgb.png` is a clean page titled "QUARANTINE FIELD LEXICON", with the line "TOKEN = SYMBOL | CASE SENSITIVE". The entries used by the message are:

| Token | Symbol | Token | Symbol | Token | Symbol |
|---|---|---|---|---|---|
| ape | A | ash | a | rag | r |
| bat | B | dew | d | sap | s |
| cup | C | elm | e | urn | u |
| fin | F | ivy | i | vet | v |
| pin | P | net | n | rut | _ |
| sun | S | tin | T | den | { |
| yak | Y | | | lid | } |

Reading the transmission left to right:

```
bat yak pin ape sun sun rut cup tin fin den    BYPASS_CTF{
elm net dew urn rag elm rut                    endure_
ash net dew rut                                and_
sap urn rag vet ivy vet elm lid                survive}
```

## Flag

```
BYPASS_CTF{endure_and_survive}
```

## Verification and dead ends

Verified: every word in the transmission has an entry in the recovered lexicon, and the result is a complete flag in the right format.

The higher bit planes saved by `work/a.py` (`xor_b1.png`, `xor_b2.png`) were not needed. The note's warning about single plates holds: no individual image was used on its own.
