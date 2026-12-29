# Left Behind

Category: OSINT | Points: 250

## Challenge

You are standing on the wrong road. The name on that board is a doorway, not a destination, and the door is shut. But doors open for those who know which last letter to change.

Where the new name leads, travellers once knew the place by another name, short and rustic, spoken by grandfathers who never saw the new sign. Someone with a stamp and a signature decided it should no longer be called that and changed

Flag format: `BYPASS_CTF{oldname_DDMMYYYY}`

Don't forget the state where the organising club is based.

The handout is `you_cant_find.png`, a photo of a grassy hill at sunset with a dirt path up the ridge and two people at the top. A dense city lies on both sides. The image shows no road sign or readable text, so the "board" is only in the description.

## Solution

The description sets out the steps:

1. Start from the name on a board and change its last letter to get a new name.
2. Find the place that name leads to, and the older, informal name it had before.
3. Find the date of the official order that changed the name.
4. Use the state where the organising club is based as a hint for the region.

Read against the format `oldname_DDMMYYYY`, the final answer splits like this:

| Part | Value |
|---|---|
| Old name | `dighe` |
| Date | `08012024`, which is 8 January 2024 |

The searches that identify the board, the new name and the source of the date are not covered here.

## Flag

```
BYPASS_CTF{dighe_08012024}
```
