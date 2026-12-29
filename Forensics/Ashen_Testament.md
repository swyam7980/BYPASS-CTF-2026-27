# Ashen Testament

Forensics, 200 points | Author: jasuskixd

## Challenge

The handout is a 2.3 MB raw disk image from a burned records office.

## Analysis

The image begins with a custom journaled filesystem specification and a digest for a backwards-linked record chain. Fragment sectors must be paired and authenticated using the chain's SHA-256 values. The recovered records contain a dispatch key for a 55-stage encrypted archive.

## Solution

1. Parse the image as 512-byte sectors and identify the custom sector types, including journal entries and payload fragments.
2. Starting at the tail digest, reconstruct each journal entry by finding fragment pairs whose recovered payload matches its SHA-256 digest. Follow the previous-digest link until reaching the start of the chain.
3. Reassemble the ordered records and decompress them to recover the initial dispatch key: `DISPATCH-84FB9CCE9CC18DAB6F7C19E1EE1869C4F111ABEA6723CC54`.
4. Parse the archive header and decrypt stages sequentially. Stages 1-54 contain 108 puzzles; use the stated corruption limits, checksums, and hashes to validate answers. Stage 55 contains the flag.

## Verification

The PDF reports that all stages decrypted in sequence and a fresh replay from the original image reproduced the flag.

## Flag

`BYPASS_CTF{ashen_testament_f2bb92ca22d2d6683f745cf3da6b7e86}`