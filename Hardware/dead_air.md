# dead air

Hardware | 150 points

## Challenge

A dead drop radio was left recording on a rooftop antenna for one night. What came through was not voice. Someone -- or something -- was clocking out bits on a wire, in bursts, with long silences between them, the way a courier taps a line when they are not sure who else is listening.

The capture has two channels. One of them is the wire that matters. The other is just the city at night.

Nobody told you the speed of the line, the size of a packet, or how the bytes are scrambled. You have the raw transitions and nothing else. Figure out the rest from the shape of the signal itself.

Handout: handout.zip -> save as dead_air.zip

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `dead_air.zip` | Handout archive |
| `capture.vcd` | The logic capture inside it, with a DATA and a NOISE channel |

## Analysis

A VCD file lists each signal change with a timestamp. On the DATA channel, all the gaps between edges are exact multiples of 42,633,015 ps. That is the bit period, about 23,456 baud, so the line is an ordinary UART at an odd speed. The NOISE channel can be ignored.

## Solution

### 1. Bits to bytes

Divide each gap by the bit period to get the bit string. Among the usual combinations of data bits, parity and stop bits, 8N1 with the least significant bit first decodes to 144 bytes with no framing errors.

### 2. Bytes to packets

The idle gaps split the 144 bytes into 48 packets of three bytes:

```text
[index, data, index ^ data]
```

The checksum holds for 34 packets, and their indexes cover 0x00 to 0x21 once each. The other 14 are decoys.

### 3. Remove the scrambling

Sorted by index, the 34 data bytes should begin with `BYPASS_CTF{`. Comparing them with that known text shows that each character has its nibbles swapped and is then XORed with a counter starting at 0x37:

```text
c = nibble_swap(p) ^ (0x37 + index)
```

### Solver

```python
# usage: python solve.py capture.vcd
import sys
T = 42633015  # bit period in ps
t = 0
v = []
for l in open(sys.argv[1]):
    l = l.strip()
    if l.startswith('#'):
        t = int(l[1:])
    elif l in ('0d', '1d'):
        v.append((t, l[0]))
b = ''.join((x[1] * round((y[0] - x[0]) / T) for x, y in zip(v, v[1:]))) + '1' * 12
i = 0
raw = []
while i < len(b) - 9:
    if b[i] == '1':
        i += 1
        continue
    assert b[i + 9] == '1'
    raw.append(int(b[i + 1:i + 9][::-1], 2))
    i += 10
P = [raw[j:j + 3] for j in range(0, len(raw), 3)]

def dec(i, x):
    x ^= 0x37 + i & 255
    return x >> 4 | x << 4 & 255

good = {i: x for i, x, k in P if i ^ x == k}
assert sorted(good) == list(range(len(good)))
print(len(P), 'packets', len(good), 'valid')
print(bytes((dec(i, good[i]) for i in sorted(good))).decode())
print('rejected:', [(hex(i), hex(x), chr(dec(i, x))) for i, x, k in P if i ^ x != k])
```

```text
48 packets 34 valid
BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}
```

## Flag

`BYPASS_CTF{B4UD_R4T3_1S_NOT_G1V3N}`

## Verification and dead ends

- The stop bit is correct on every byte, which confirms the baud rate and the 8N1 setting.
- The valid packets cover every index from 0 to 33 with no repeats or holes.
- The scrambler formula was derived from the 11 characters of the flag prefix. It then turned the other 23 bytes into readable text with a closing brace.

The 14 rejected packets are the trap. Four of them (0x04, 0x06, 0x19 and 0x1d) reuse an index that a valid packet also has, so ignoring the checksum could overwrite good characters. The other ten have indexes past the end of the message.

