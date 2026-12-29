# The Drawer Ledger

Steganography, 150 points

This writeup is incomplete. It shows where the data is hidden, but not how the final message is decoded.

## Challenge

Firefly scavengers kept a running joke about the treasures they rescued from abandoned offices. The archive clerk's duplicate-colored filing labels were shuffled during a blackout, and the inventory registers still disagree. With the final supply run approaching, recover the one selection worth saving.

**Flag format:** `BYPASS_CTF{...}`

fyi, these images are ai generated, we ran out of memes xD

Handout: `The_Drawer_Ledger.png`, a 2304x2304 palette PNG.

## Analysis

The clue is "duplicate-colored filing labels". The PNG has a 256-entry palette with only 64 distinct colours, each repeated exactly four times. Four entries that look the same can be swapped without changing the picture, so the choice of entry can carry 2 bits per pixel. An ordinary viewer shows nothing unusual.

The file has no data after `IEND`, so the hidden content is in the palette indices.

## Solution

Group the palette entries by colour and give each entry a rank from 0 to 3 within its group. Then replace every pixel with its rank. The script also prints the first bytes of the 2-bit stream for row and column order, two rank orders and both bit orders.

```python
from PIL import Image
import numpy as np
im=Image.open("The_Drawer_Ledger.png"); p=im.getpalette()
g={}
for i in range(256): g.setdefault(tuple(p[i*3:i*3+3]),[]).append(i)
rank=np.zeros(256,np.uint8); gid=np.zeros(256,np.uint8)
for n,(c,v) in enumerate(g.items()):
    for r,i in enumerate(v): rank[i]=r; gid[i]=n
d=np.array(im)
r=rank[d]
print("rank hist",np.bincount(r.ravel()))
for name,a in [("row",r.ravel()),("col",r.T.ravel())]:
    for perm in [(0,1,2,3),(3,2,1,0)]:
        v=np.array(perm,np.uint8)[a]
        bits=np.stack([v>>1,v&1],1).ravel()
        for bo in ("big","little"):
            b=np.packbits(bits,bitorder=bo).tobytes()
            print(name,perm,bo,b[:48])
```

The rank map `r` shows three things when viewed as an image: readable text inside the title lettering, fainter text near the upper left, and a large square block of noise-like data in the middle.

Reading that text in full and decoding the central block are not covered here. It is also not established how the "shuffled" labels and the disagreeing registers in the description fit in.

## Flag

The flag value is not included in this writeup.
