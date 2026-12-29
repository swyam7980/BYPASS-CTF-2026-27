# Jackson's Lost Patrol

OSINT, 150 points | Author: jasuskixd

## Challenge

The handout is a small PNG survey image with a patrol map and uncertain landmark sightings.

## Analysis

The image contains non-standard PNG chunks: JSON survey instructions and an encrypted payload. Six terrain panels are scrambled by affine transforms, and the JSON provides anchor points and noisy sightings. A second map hidden in the payload carries 17 encrypted bulletins.

## Solution

1. Use the anchor pixels to recover each panel's affine transform, then restore the six panels to their logical layout.
2. Match each sighting against each panel in all rotations and reflections, allowing the stated cell errors. Hash the recovered locations to derive the key for the embedded image.
3. Match the six plates in the decrypted image to the atlas. Use their distance constraints to disambiguate matches, then read the marked characters and base32-decode the dispatch key.
4. Decrypt the bulletins in order. Solve their paired puzzles using the specified constraints and validation checks; bulletin 17 yields the flag.

## Verification

The PDF reports that the recovered image matched its expected SHA-256 and the ordered bulletins decrypted successfully to the flag.

## Flag

`BYPASS_CTF{7h3_5n0w_k3p7_0ur_53cr37}`