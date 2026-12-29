# Marlene's Ledger

Cryptography, 100 points | Author: jasuskixd

## Challenge

A researcher's notebook contains four calibration problems and 24 sealed notes. Each note depends on the answer to the previous one.

## Analysis

The JSON describes the sealing scheme. Each note's key is derived from the previous answer and a salt; an HMAC-SHA256 stream is XORed with the ciphertext, then zlib decompresses the result. A stored SHA-256 digest validates each plaintext. The first token is derived from four calibration puzzles.

## Solution

1. Solve the calibration problems: a linear system over a finite field, a polynomial with corrupted samples, a set of modular residues combined by the Chinese Remainder Theorem, and a subset selected from power sums.
2. Hash the canonical calibration answers as a compact JSON array to obtain the initial token.
3. Solve notes 1 through 23 in order. The PDF uses robust fitting for corrupted data, modular linear algebra, CRT, meet-in-the-middle search, parsing, and recurrence recovery, among other techniques.
4. Use each exact canonical answer to open the next note; note 24 contains the flag.

## Verification

The PDF reports that all 24 notes passed their stored SHA-256 checks and a replay from the original JSON produced the same flag.

## Flag

`BYPASS_CTF{m3rcy_w45_n3v3r_4_num83r}`