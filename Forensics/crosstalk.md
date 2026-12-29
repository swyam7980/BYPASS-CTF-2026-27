# crosstalk
Forensics, 200 points

## Challenge

Author: devjr

An endpoint was beaconing out while an encrypted blob sat on disk. We captured the traffic and grabbed the blob. Work out what actually left the network, then open it. Files: capture.pcap and dump.bin.

Flag format: BYPASS_CTF{...}

## Files

| File | What it is |
|---|---|
| `capture.pcap` | 16 DNS queries |
| `dump.bin` | 512-byte encrypted blob |
| `work/` | Packet parsers and many decryption attempts |

## Analysis

All 16 packets query the same name. Its first label is hex:

```
6e6f745f7468655f7265616c5f6368616e6e656c.example.com
not_the_real_channel
```

So the query name is a decoy. `work/diff.py` compares the packets with the ID and checksum fields blanked out, to see what else changes. The data is in the 16-bit DNS transaction IDs. Split each ID into its two bytes and read them in packet order:

| Part | Value |
|---|---|
| High bytes | `USE_THE_LOW_IDS!` |
| Low bytes | `3285e642a1affbbb46ffa9749cebe34a` |

The high bytes are an instruction, and the 16 low bytes are the obvious key candidate for `dump.bin`.

## Solution

The full solve is not recorded in this folder. The first half, recovering the hidden bytes, is clear from the files. The second half is only partly documented.

### 1. Extract the transaction IDs

From `work/crosstalk_solve.py`:

```python
while off < len(p):
    n = struct.unpack('<I', p[off+8:off+12])[0]
    f = p[off+16:off+16+n]; off += 16+n
    dns = f[14+20+8:]
    ids.append(dns[:2]); names.add(bytes.fromhex(dns[13:13+dns[12]].decode()))
hi, lo = bytes(i[0] for i in ids), bytes(i[1] for i in ids)
```

### 2. Decrypt the blob

The same script, the last one written in the folder, treats `dump.bin` as XORed with a SHA-256 counter keystream:

```python
def dec(key):
    ks = b''.join(hashlib.sha256(key+b'CTR'+i.to_bytes(4,'big')).digest() for i in range(len(ct)//32+1))
    return bytes(a^b for a,b in zip(ct, ks))
```

It runs this with the low bytes and then the high bytes as the key, and searches the output for a flag. Its output was not saved, so the folder does not show whether this is the right construction.

## Flag

No flag is recorded in this folder or in the progress notes.

## Verification and dead ends

Verified: the decoy query name, the `USE_THE_LOW_IDS!` message and the 16 low bytes.

Not verified: that the low bytes are the key as they stand, and that the SHA-256 counter mode is the right cipher. The progress notes still list the cipher as unknown. The challenge is listed as solved on the team's scoreboard.

The other scripts test standard options without a recorded success:

- `solve.py`: XOR, RC4, ChaCha20, Salsa20 and AES in ECB, CBC, CFB, OFB, CTR and GCM modes, with several hashes of the key.
- `blocks.py`, `ivs.py` and `anyoff.py`: other IVs, and data starting at any offset in the blob.
- `kdf.py`, `wide.py` and `wide2.py`: wider sets of derived keys and ciphers.
- `vant.py`: the block cipher from the VANTAGE challenge.

`plant.py` creates test blobs with a known flag, for checking the search scripts. A few saved outputs contain lines marked `HIT` or `TXT`, but the ones checked for this writeup sit beside unreadable bytes.
