# Echoes of the Old World

OSINT, 250 points

## Challenge

Author: 4N5H-007

*Some places survive the end of the world. Their names rarely do.*

Buried beneath the debris of an abandoned quarantine zone, a weathered photograph was recovered from a survivor's journal. On its reverse, a few words remained legible.

> “I remember the evenings before the sirens, the warmth of those windows, and the quiet familiarity of that street.
>
> We never shared a wall, though we shared a neighbour.
>
> When they ordered us to evacuate, I left the keys beneath the counter. I thought I'd be back by morning.
>
> Years later, someone passing through told me the old sign was gone. A different name now hangs where mine once stood.
>
> I never learned what it was.”

The journal ends there. The street, however, still has a story to tell.

**Discover the name that replaced the one left behind.**

**Flag Format:** `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `somewhere.png` | Evening photo of a poster-covered pole on a city street, with a lit jeweller's window behind it |
| `work/a.py` | Lists PNG chunks, crops and enlarges parts of the photo, tries to read the QR code |
| `work/q.py` | Rebuilds the QR grid from hand-placed reference points and tries to decode it |
| `work/osm.json` | Saved OpenStreetMap extract for the area |
| `work/o.py` | Lists named shops from that extract |

## Analysis

The photo gives three useful clues:

- The shop sign on the right reads `JUBILER`, Polish for jeweller.
- The scraps of poster on the pole are in Polish and advertise antiques.
- The visible part of a car plate starts with `W`, the letter used for the Warsaw region.

The journal says the writer's shop and the shop in the photo "never shared a wall", but "shared a neighbour". Read literally, the target is on the same street, close to the jeweller, with one business between them. The answer is the name now on the writer's old shop.

## Solution

The full solve is not recorded in this folder. In particular, there is no note of how the exact street was identified. The files show the following.

1. `work/a.py` made the enlarged crops `shop.png`, `top.png`, `bot.png` and `qr.png`.
2. The search settled on ulica Oleandrów in Warsaw. `work/osm.json` covers that street and its neighbours (Polna, Mokotowska, Marszałkowska and others).
3. `work/o.py` lists the named businesses in a narrow longitude band around Oleandrów. The extract includes:

| Name | Address | Type |
|---|---|---|
| Rojewscy | Oleandrów 5 | jewellery |
| John & Mary | Oleandrów 5 | bags |
| Kopi | Oleandrów 4 | jewellery |

Rojewscy fits the jeweller in the photo. John & Mary is at the same street number, a few metres to the west, and was taken as the name that replaced the old sign.

## Flag

```
BYPASS_CTF{JOHN_&_MARY}
```

This is the main candidate in the progress notes, marked there as likely (about 75%).

## Verification and dead ends

Seen in the files: the `JUBILER` sign, and the Oleandrów shops in the map extract.

Inferred: that Rojewscy is the shop in the photo, and that John & Mary took over the writer's premises. The folder has no older street image or business listing showing the previous sign.

The challenge is listed as solved on the scoreboard, but the notes do not say which spelling was accepted. The alternates were `John_&_Mary`, `JOHN_AND_MARY`, `john_and_mary` and `Rojewscy`.

Two scripts work on the QR code on the pole. No decoded text was saved, so its content is unknown here.
