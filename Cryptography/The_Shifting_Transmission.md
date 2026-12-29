# The Shifting Transmission

Cryptography, 150 points | Author: 4N5H-007

## Challenge

Ten damaged transmission exposures have lost their order and some orientations. Their incomplete symbols conceal an encrypted message in a video containing 780 frames and no audio.

## Analysis

The video consists of repeated slides: rules, ten damaged 5x5 plates, and a ciphertext. The rules specify one master alphabet square with I/J sharing a cell, eight valid states and two corrupted plates, a fixed sequence of adjacent row swaps, and uncertain rotations on plates without orientation markers.

## Solution

1. Detect scene changes and transcribe the rules, plates, and ciphertext.
2. Backtrack over plate assignments and allowed rotations. Reject any assignment that places a symbol in conflicting cells; the constraints leave one consistent master square.
3. The state order is `C3 K6 F2 W2 H5 M1 D8 G9`; the corrupted plates are `Q3` and `B7`.
4. Decrypt each letter using the corresponding state, shifting one row up and one column left. The result is `ashes remember every footstep through the snow`.

## Verification

The PDF reports one valid backtracking solution, a complete master square, and readable plaintext matching the stated word lengths.

## Flag

`BYPASS_CTF{ashes_remember_every_footstep_through_the_snow}`