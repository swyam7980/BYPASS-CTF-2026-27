# Nocturne Relay

Steganography, 250 points

## Challenge

> An abandoned radio station breaks years of silence. Its final transmission carries a message from someone long presumed dead.

Handout: `Nocturne_Relay.wav`. No remote target.

## Files

- `Nocturne_Relay.wav` (8.5 MB): 8 kHz stereo 16-bit PCM. Besides `fmt ` and `data` it has two custom chunks: `nrly` (a JSON model of the audio line) and a JSON note followed by an `nARC` payload of about 6.8 MB of u16 samples.
- `work/info.py`: lists the RIFF chunks.
- `work/a.py` ... `work/f.py`: DTMF detection experiments (fixed grid, gap search, clock-scaled Goertzel, mid/side split, transition tracking).
- `work/g.py`: decodes the transcribed DTMF packets (Hamming(7,4)) into the zlib dispatch.
- `work/h.py`: resolves the damaged packet bytes against the stream CRC, then opens record 1 from the `nARC` stream.
- `work/fw.py`: the record framework (`recs`, `cts`, `submit`).
- `work/s1.py` ... `work/s37.py` (plus `s26b.py`): per-record solvers. `work/lin.py` has the shared modular algebra.
- `work/reg.py`: a registry that maps every solved record type to its solver and runs the rest of the chain.
- `work/rec1.bin` ... `work/rec61.bin`, `work/ans*.json`: the decrypted records and accepted answers. `rec61.bin` is the flag.

## Analysis

The `nrly` chunk says how to read the audible part:

```
{"model":"NR2","pilot":"0123456789ABCDEF","nominal_samples":600,"packet_samples":[480,600],
 "sync":"DABCA1","length_digits":3,"line":"DTMF","fec":"Hamming(7,4)/column/MSB",
 "packet":"NR|idx:u8|total:u8|stream_crc:u32be|len:u8|data|crc:u32be","stream":"zlib"}
```

So the PCM is DTMF. A pilot sends the 16 keys in nibble order, then packets of digits with alternating 480/600-sample symbols. Each packet is Hamming(7,4) protected and column-interleaved. Two details make it harder: every DTMF frequency is shifted by a sample-clock factor (the scripts use 0.976), and the symbol lengths alternate, so a fixed-window decoder slips.

The second JSON note describes the hidden layer. The `nARC` payload is little-endian u16 samples, and only the low nibble of each one matters. Read high nibble first, they form a stream of `u32le length || ciphertext` items. Record `q` is `XOR SHAKE256("NR" || u32be(q) || previous)` and then zlib, where `previous` is the dispatch for record 1 and after that the previous record's answers joined by LF. There are 61 records, and the last one is the flag. Records 1 to 60 each hold two puzzles.

## Solution

1. **Read the pilot and packets.** The scripts `a.py` to `f.py` build the decoder step by step. The working approach (`d.py`, `f.py`) splits the stereo into mid and side, tracks the 8 tones with sliding Goertzel sums at the clock-scaled frequencies, and segments symbols on tone changes. The pilot gives the digit-to-nibble alphabet `1A57BC032*4#8D96`.
2. **Decode packets** (`g.py`). Eight transcribed packets are run through Hamming correction for both bit orders and both interleavings. The packets that start with `NR` and pass their CRC are ordered by `idx`, and their data is joined and inflated.
3. **Fix the damaged packets** (`h.py`). Two 12-byte chunks each had two candidate readings. The pair whose CRC matches the stream CRC `0x3ce58395` gives the dispatch `DISPATCH-8BCA4C20891185CEC89E713653528083E810976A49B54148`.
4. **Hidden stream** (`fw.py`). Take the low nibbles of the `nARC` samples and split the result into the 61 length-prefixed ciphertexts.
5. **Records 1 to 60.** `show.py` prints a record, `sN.py` solves it, and `submit()` keeps the answers only if the next record inflates. Once the puzzle types start to repeat, `reg.py` maps each record name to its earlier solver and runs the remaining records automatically.
6. Record 61 decrypts to the flag.

Record types seen in the chain (most of them twice):

| Family | Records |
|---|---|
| Signal | Phantom Choir: Detuned Pilot, Quiet Carrier: Overlapping Frames, Trellis Echo, Spectrum Card, Resonance Kernel, Black Pendulum: Phantom Clock |
| Codes and ciphers | Carry Cipher, Column Cipher, Cipher Cages, Split Codeword, Unwritten Parities, Parity Cathedral: Twin Choirs, Feedback Alphabet, Projective Alphabet |
| Algebra | Triangular Function, Nonlinear Parity, Integer Lifts, Exponent Ledger, Circular Multiplication, Frozen Recurrence, Congruence Matrix |
| Image and archive | Calibration Film, Serpentine Film, Erased Stripes, Mosaic of Salt, Ivory Mosaic, Archive of Echoes: Broken Directory, Anonymous Scans |
| Geometry and other | Field of Mirrors, Relative Datum, Network Projection, Polyform Foundry, Postfix Scriptorium, Reversible Loom |

## Flag

`BYPASS_CTF{nocturne_relay_155faf4e66694bf62f8d6094d2c275e6}`

## Verification and dead ends

- Verified: `rec61.bin` holds the flag, which matches `PROGRESS.md`. Every record in between only exists because the previous answers decrypted it (`submit` prints `WRONG` and saves nothing on a zlib failure). Several solvers (for example `s1.py`, `s11.py`) also check their answer against the record's `answer_sha256` with `fw.okh`.
- Dead ends: decoding DTMF at the nominal frequencies on a fixed 600-sample grid (`a.py`, `b.py`) gave garbage at the packet boundaries. The fix was the 0.976 clock factor and the alternating 480/600 lengths.
- `s26b.py` and `a26.json` look like a second pass at record 26 (Archive of Echoes plus Phantom Choir). `reg.py` reads the stored `a26.json` for that record instead of running it again.
