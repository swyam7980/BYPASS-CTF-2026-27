# Butter+Flyyy

Category: Miscellaneous. Points: 150.

## Challenge

The cities went quiet long ago, but the birds never left.

Some say that wire once carried five voices, and each voice owned a single word. None of them ever spoke alone, and a thing said in the wrong order is only noise. Let them speak the way a man speaks when he vouches for himself, and the sky behind them will remember where each one stood.

But what sat on that wire was never only what the eye can see.

`butterflyy.zip` unpacks to five PNGs: `i.png`, `am.png`, `a.png`, `good.png` and `boy.png`.

## Analysis

The filenames are the "five voices", each owning one word. A man vouching for himself says "I am a good boy", so the order is `i, am, a, good, boy`. Side by side in that order, the panels form one continuous picture of birds sitting on wires.

"Never only what the eye can see" points at data hidden in the pixels. The order matters because a bit stream read row by row across the joined image crosses all five panels.

## Solution

### 1. Join the panels

```python
import re
from PIL import Image
import numpy as np
A = [np.array(Image.open(f'{n}.png').convert('RGB')) for n in ['i', 'am', 'a', 'good', 'boy']]
F = np.concatenate(A, 1)
H, W, _ = F.shape
Image.fromarray(F).save('full.png')
```

### 2. Search the bit planes

Take the RGB bits of the joined image in row order, pack them at each of the eight bit offsets, and report flag-like strings with their pixel position:

```python
for bit in range(3):
    s = (F >> bit & 1).reshape(-1)
    for o in range(8):
        b = np.packbits(s[o:]).tobytes()
        for m in re.finditer(b'(?i)bypass|ctf\\{|flag|[\\x20-\\x7e]{17,}', b):
            p = (m.start() * 8 + o) // 3
            print(bit, o, m.start(), 'xy', p % W, p // W, b[m.start() - 24:m.start() + 60])
```

A wider search adds the channel orders, column scans, bottom-up rows, inverted bits and both bit orders:

```python
import itertools

def test(bits, tag):
    for inv in (0, 1):
        for off in range(8):
            for o in ('big', 'little'):
                b = np.packbits(bits[off:] ^ inv, bitorder=o).tobytes()
                m = re.search(b'BYPASS|bypass|CTF\\{|flag\\{|QllQQVNT|[\\x20-\\x7e]{16,}', b)
                if m:
                    print(tag, inv, off, o, m.start(), b[m.start():m.start() + 100])
for bit in range(4):
    P = F >> bit & 1
    for r in range(1, 4):
        for chs in itertools.permutations(range(3), r):
            Q = P[:, :, list(chs)]
            test(Q.reshape(-1), (bit, chs, 'row'))
            test(Q.transpose(1, 0, 2).reshape(-1), (bit, chs, 'col'))
            test(Q[::-1].reshape(-1), (bit, chs, 'rowflip'))
```

The exact bit plane and offset of the hidden string are not covered here. The low-bit planes viewed as images look like noise, so searching the packed bytes is the way to go.

## Flag

```
BYPASS_CTF{YOu_GOt_FlaG}
```
