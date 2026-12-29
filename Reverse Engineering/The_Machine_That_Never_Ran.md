# The Machine That Never Ran

Reverse Engineering | 250 points

## Challenge

Author: devjr

A crate of papers came with a mechanical computer: a 5x6 bed of interchangeable geared parts, driven by a single plunger and a wind-up spring. The machine itself is gone, but someone rebuilt it in software.

The attached program is the machine. Run it: it shows a tray that was set up and never wound, and asks for the tray after the spring is wound and allowed to run down. Feed it the correct resting tray and it prints the flag.

Figure out how the machine steps.

Handout: the-machine

Flag format: `BYPASS_CTF{...}`

## Files

- `the-machine` (about 26 KB): a 64-bit x86 ELF program. It shows a starting tray and prints the flag when given the correct resting tray.

## Analysis

The program simulates a 5x6 bed of geared parts. Each cell is empty or holds a part of type `B`, `L`, `F` or `X` with a rotation from 0 to 3. The spring drives seven turns, and each turn starts with one strike that spreads from part to part.

The flag is not compared with anything in the program. It is decrypted with a key made from the tray, so the resting position has to be worked out by understanding the step function at `0x1003780`, which takes `(row, col, face, parent)`.

## Solution

### 1. The stepping rule

Faces 0 to 3 are up, right, down and left. A part only connects through its live faces, which are its rotation plus these offsets, modulo 4:

| Part | Offsets |
|---|---|
| `B` | 0, 1 |
| `L` | 0, 2 |
| `F` | 3, 0, 1 |
| `X` | 0, 1, 2, 3 |

Each turn begins with a strike on cell (2,0) from face 3 (left). For every strike:

1. Nothing happens if the face is dead, the cell is empty, or the cell has already been struck twice this turn.
2. Normally the part advances by 1. It steps back instead (+3 modulo 4) if this is its second strike this turn, or if any neighbour other than the one that struck it has already moved this turn.
3. The part then strikes its neighbours depth first, in the order face+1, face+2, face+3, using the faces that were live before it moved.

The strike counts are reset at the start of each turn.

### 2. Simulate seven turns

The script reads the parts and starting rotations from the file, applies the rule seven times and decrypts the flag as described in step 3:

```python
# usage: python solve.py the-machine
import struct, sys
d = open(sys.argv[1], 'rb').read()
B = 0x1000000
parts = [d[o:o + 6].decode() for o in (struct.unpack_from('<Q', d, 0x3b0 + 8 * i)[0] - B for i in range(5))]
start = [list(struct.unpack_from('<6i', d, 0x330 + 24 * i)) for i in range(5)]
DR = struct.unpack_from('<4i', d, 0x200)  # row and column offsets of faces 0..3
DC = struct.unpack_from('<4i', d, 0x240)
FACES = {'B': (0, 1), 'L': (0, 2), 'F': (3, 0, 1), 'X': (0, 1, 2, 3)}

def turn(rot):
    n = [[0] * 6 for _ in range(5)]

    def strike(r, c, f, parent):
        if not (0 <= r < 5 and 0 <= c < 6) or parts[r][c] == '.':
            return
        live = {(rot[r][c] + o) % 4 for o in FACES[parts[r][c]]}
        if f not in live or n[r][c] > 1:
            return
        jam = n[r][c] == 1 or any((0 <= a < 5 and 0 <= b < 6 and n[a][b] and ((a, b) != parent) for a, b in ((r - 1, c), (r, c + 1), (r + 1, c), (r, c - 1))))
        n[r][c] += 1
        rot[r][c] = (rot[r][c] + (3 if jam else 1)) % 4
        for g in ((f + 1) % 4, (f + 2) % 4, (f + 3) % 4):
            if g in live:
                strike(r + DR[g], c + DC[g], (g + 2) % 4, (r, c))
    strike(2, 0, 3, None)

def show(rot):
    return [''.join(('.' if p == '.' else str(v) for p, v in zip(P, R))) for P, R in zip(parts, rot)]

def decrypt(tray):
    M = 2 ** 64 - 1
    h = 0xcbf29ce484222325
    for ch in '\n'.join(tray).encode():
        h = (h ^ ch) * 0x100000001b3 & M
    x = h or 1
    out = []
    for k in d[0x3e0:0x420]:
        x ^= x << 13 & M
        x ^= x >> 7
        x ^= x << 17 & M
        out.append(k ^ x & 255)
    return bytes(out)

rot = [r[:] for r in start]
for t in range(7):
    turn(rot)
print('\n'.join(show(rot)))
print(decrypt(show(rot)))
```

The resting tray is:

```
100331
301132
22303.
222210
3010.0
```

### 3. Decrypt the flag

1. Join the rows with newlines and hash them with 64-bit FNV-1a.
2. Use the hash as the seed of a xorshift64 generator with shifts 13, 7 and 17.
3. XOR the low byte of each state with the 64 bytes stored at `0x10003e0`.

## Flag

```
BYPASS_CTF{the_machine_that_never_ran_remembers_who_moved_first}
```

## Verification

Verified:

- The original step function was also emulated in Unicorn, and all 30 rotations matched the Python version after each turn.
- The decrypted text is readable and fits the flag format.

The rule depends on three details that are easy to miss: the outgoing faces are the old ones, the part that delivered the strike is left out of the jam test, and the counts are reset every turn.

