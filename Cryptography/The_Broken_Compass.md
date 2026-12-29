# The Broken Compass

Cryptography, 150 points

This writeup is incomplete. It covers what the handout shows and the order of work the journal implies. The decoded messages were not recorded.

## Challenge

Beyond the quarantine zone, a missing survivor left behind three intercepted transmissions, a shattered stencil, and two compasses that disagree.

His journal is all that remains. Somewhere between the damaged fragments and the distorted signals lies his final message.

Not every direction leads to the truth.

**Flag format:** `BYPASS_CTF{...}`

Handout: `The_Broken_Compass.html`, a self-contained page with a field journal, a stencil workbench and a transmission reader. The puzzle data is embedded as JSON.

## Analysis

This is a turning grille (Cardan grille) on a 20x20 grid. The grille is in seven pieces, and there are three 20x20 letter grids named EMBER, QUARRY and CACHE. Laying the grille on a grid exposes some letters, and turning it a quarter-turn exposes others.

The journal supplies the rules:

- The pieces are rotated. Edge marks must agree along whole seams, and marks labelled `F` belong on the outer frame. Only eight different marks exist, so one matching mark proves little.
- The copper rivet marks the upper-left corner.
- Twenty-five squares are damaged ("scars"). Over four quarter-turns every position must be open exactly once, and no group of four related positions has more than one scar, so each scar can be worked out from the other three.
- Two dials give the turning order. WREN starts east and goes clockwise, MOTH starts west and goes counterclockwise. One is false.
- The first burst is read in a row snake from the northwest. The right dial produces the check text `CHECK/EMBER-27/`.
- Each burst explains how to read the next. A centred dot is a space, and reading stops at the first `#`.

## Solution

The journal implies this order of work:

1. Rotate and place the seven pieces so the seams and frame marks agree. Green seam marks in the page show physical fit only.
2. Repair the 25 scars with the "open exactly once" rule.
3. Read EMBER with each dial and keep the one that gives `CHECK/EMBER-27/`. That text is only a check and is not part of the answer.
4. Follow the instructions in EMBER to read QUARRY, then those in QUARRY to read CACHE.
5. Join the words of the final record with underscores inside `BYPASS_CTF{...}`.

The page has the tools for this by hand: piece rotation, scar repair, four stencil orientations and eight scan paths. It does not verify answers. No script was used, and the assembled grille, the correct dial and the text of the bursts are not covered here.

## Flag

The flag value is not included in this writeup.
