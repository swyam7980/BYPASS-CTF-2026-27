# The Last Witness

Hardware, 250 points

## Challenge

Author: jasuskixd

Twenty years after the outbreak, a recorder recovered from a sealed FEDRA research station still holds its final testimony. Its battered 8051 controller has outlasted its creators. Recover the last surviving record.

**Flag format:** `BYPASS_CTF{sha256_digest}`

## Files

| File in `extracted/` | What it is |
|---|---|
| `board.net` | Netlist: 8051, 27C256 ROM, battery-backed RAM, ADC, two PCF8574 I/O expanders driving an 8x8 matrix |
| `reader.bin` | 32 KiB ROM dump taken with scrambled wiring |
| `continuity.csv` | Partial map from logical to reader address and data lines |
| `code-probe.csv` | Ten known bytes at known logical addresses |
| `scope-1.vcd`, `scope-2.vcd` | Two logic captures of the I2C bus and serial output |
| `submission.txt` | How to build the byte stream to hash |

## Analysis

The logged measurements are in the battery-backed RAM, and there is no dump of that RAM. The serial output does not send it in the clear either: each transmitted byte is an XOR of several RAM bits, chosen by tables in the ROM and by values seen on the I2C bus.

That makes every captured byte a set of linear equations over GF(2). The RAM is 1 KiB, or 8192 unknown bits, and two captures give enough equations to recover nearly all of it. The ROM has to be unscrambled first, because it holds the tables.

## Solution

### 1. Unscramble the ROM

`work/unscr.py` tries every assignment of the six unknown address lines and six unknown data lines, and keeps those that agree with all ten probe bytes. Six candidates remain (`work/rom_*.bin`). `work/dis.py` is the 8051 disassembler behind the `.lst` files.

### 2. Decode the captures

`work/vcd.py` loads the captures and `work/dec.py` decodes the I2C traffic. `work/ser.py` reads the serial line as 11-bit characters with a ninth address bit, following the drifting bit clock. The two captures run at different speeds and need different signals inverted.

Frames are 16 bytes and are kept only if this CRC-16 matches:

```python
def crc16(b):
    c=0xffff
    for x in b:
        c^=x<<8
        for _ in range(8): c=((c<<1)^0x1021 if c&0x8000 else c<<1)&0xffff
    return c
```

### 3. Solve for the RAM

`work/solve.py` rebuilds the firmware's choice of RAM bits for each byte, writes one equation per bit, and runs Gaussian elimination. `work/t3.py` compares ROM candidates by counting contradictions. `work/rec.py` leaves out frames with repeated identifiers, solves the system, and saves the RAM image and remaining free bits in `work/st.pkl`.

The ROM tables also describe RAM faults: six pairs of addresses that read back as a mix of each other, and three dead addresses per capture mode.

### 4. Decode the records

`work/fin.py` and the faster `work/fin2.py` finish the job.

1. The RAM has 64 slots of 16 bytes. Serial `s` is stored in slot `(s*29+19) & 63`, with its bytes permuted by a table at `0x16a0`.
2. ADC values are encoded with a substitution table at `0x1700` and stored as differences from the previous sample. Each group has eight samples.
3. The six faulty pairs are brute-forced. Valid values must satisfy each record's CRC-8 and a six-byte checksum sent in a separate frame.
4. Complete groups are sorted by generation (`0xfe`, `0xff`, `0x00`). Serial numbers wrap past 65535, so the groups run from 65504 through 65535 and on from 0.
5. Each sample in a complete group is packed as six little-endian 16-bit words (serial, ADC0 to ADC3, T1 total), and the whole stream is hashed with SHA-256.

## Flag

```
BYPASS_CTF{9a549df95f703b1ba88fcc1f1137edc48697ca629dc99dc12a2ce4c726b2729f}
```

## Verification and dead ends

Built into the scripts: the probe bytes check the ROM, the CRC-16 checks the frames, and the CRC-8 and six-byte checksum check the repaired RAM.

The scripts print a digest for each of the three generations, and their output was not saved. The digest above comes from the progress notes. That it belongs to generation `0x00`, the newest after the counter wraps, is inferred from the scripts, which print the sample values only for that generation. Likewise, `rom_812131014_470613.bin` appears to be the ROM used, because `work/t4.py` names it.

`fin.py` tries every combination of repairs at once. `fin2.py` checks part of the checksum early to cut the search down.
