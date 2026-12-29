# Dead Air II

Category: Miscellaneous | Points: 250

## Challenge

Twenty years after the Cordyceps outbreak, a long-abandoned FEDRA evacuation terminal mysteriously comes back online.

Every dusk, the voice of a dead officer echoes through the quarantine zone, drawing the infected closer to twelve survivors awaiting a Firefly rescue.

The last Firefly operator left behind a fractured system, conflicting testimonies and one final transmission.

Silence the broadcast before nightfall. And when you're lost in the darkness, look for the light.

There is no downloadable handout. The challenge is a web game.

## Overview

The game is a fake desktop called BypassOS v2, with the apps Power, Dispatch, Radio, Floor plan, Console, Memory and Isolation. The opening instruction is "Find both runners. Cut the broadcast."

There are two kinds of work:

- Circuit puzzles inside the apps. The final puzzle takes five of their answers as input.
- Live rounds, where the screen arrives as a stream of images and the player has to react in time.

## Solution

### 1. Circuit answers

| App | Answer |
|---|---|
| Power | `542453332222464` |
| Dispatch | `EABGCDFH` |
| Radio | `452342115340061` |
| Floor plan (East) | `NNEESSSSWNNNESW` |
| Console | `BGGGHHBBGAHHBEAADDEEAIDDCEIIFFCCCIFF` |
| Memory | `BQMCNGPLAKDEJFH` |
| Isolation | `BIMPV` |

How each circuit answer was worked out is not covered here.

### 2. Live rounds

In some rounds a light starts green, blends in with the others and has to be tracked. In others you move through gaps in moving walls.

In the antenna rounds (7 to 9) you keep a cross on a moving ring while the controls are rotated or mirrored. Measured behaviour:

- Each request moves the cross by 0.24 times the pointer's offset from the centre, with no momentum.
- The ring orbits at a radius of 18 px and 1.5 rad/s.
- The control mapping changes only when a lock completes.

These rounds were passed with a helper script that estimates the current mapping from how the cross moves after each request and aims at the ring's predicted position. The script is not included here.

### 3. The last broadcast

The final puzzle has 15 beats and combines the earlier answers:

1. The caller is the next one in the Dispatch roster, which has eight slots.
2. At replayed slots 2, 6 and 7, the direction reverses before the hop.
3. The hop length is the Radio digit plus one, around the 15 Memory beads.
4. The line letter is the bead's pad value plus the beat number (from 0), modulo 25.
5. If the line is in the Isolation set it is HOT, so step forward one hop on the Console rack from the bead's socket number. Otherwise it is COLD and the step goes backward.
6. The rack letter at that cell is the output for the beat.

```python
roster = 'EABGCDFH'
replays = {2, 6, 7}
radio = '452342115340061'
beads = 'BQMCNGPLAKDEJFH'
hot = set('BIMPV')
rack = 'BGGGHHBBGAHHBEAADDEEAIDDCEIIFFCCCIFF'
KNOWN = [('E', 5, 'G', 'Q', 'COLD', 1), ('A', 6, 'H', 'S', 'COLD', 9)]

def pad(ch):
    return int(ch) if ch.isdigit() else ord(ch) - 55

def run(start=0, direction=1):
    pos, rows, out = (start, [], '')
    for beat in range(15):
        slot = beat % 8
        if slot + 1 in replays:
            direction = -direction
        hop = int(radio[beat]) + 1
        pos = (pos + direction * hop) % 15
        line = chr(65 + (pad(beads[pos]) + beat) % 25)
        is_hot = line in hot
        cell = (pos + (hop if is_hot else -hop)) % 36
        rows.append((roster[slot], hop, beads[pos], line, 'HOT' if is_hot else 'COLD', cell + 1))
        out += rack[cell]
    return (rows, out)
if __name__ == '__main__':
    rows, out = run()
    for i, r in enumerate(rows, 1):
        print(f'{i:2}', *(str(v).ljust(5) for v in r), rack[r[5] - 1])
    print('known beats match:', rows[:2] == KNOWN)
    print('ANSWER:', out, len(out))
```

The game shows two example beats, which are the `KNOWN` rows, and the script matches both. The 15-letter result is the input for the final cutoff:

```
BGGGBGGGDEAHBBG
```

## Flag

The flag value is not included here.
