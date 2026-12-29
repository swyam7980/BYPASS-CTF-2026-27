# Residual Signal

Miscellaneous, 250 points | Author: devjr

## Challenge

The challenge description is “Scroll UP/DOWN.” The target is the CTF homepage and its custom scrollbar artwork.

## Analysis

The scrollbar uses a large RGBA PNG with embedded metadata. The metadata describes a multi-layer extraction. Preserving the raw pixel channels matters because browser canvas rendering can alter values for transparent pixels.

## Solution

1. Read the PNG metadata and extract the first message from the blue-channel low bits in the specified pixel order. It reveals how to decode the remaining rows.
2. For each remaining row, derive the start position from its alpha values, scan in alternating directions, cycle through RGB channels, pack the low bits into bytes, and undo the specified byte-delta transform. The embedded CRC32 validates this layer.
3. The recovered payload contains a WAV stream. Reorder its equal-sized segments, reverse the specified segments, and interleave them. Its CRC32 confirms the reconstruction.
4. Render the reconstructed audio's spectrogram with the indicated Hann window and stride. The flag appears in the image.

## Verification

Both embedded CRC32 checksums matched the values in the challenge data.

## Flag

`BYPASS_CTF{DUSK_F4LLS_TW1CE}`