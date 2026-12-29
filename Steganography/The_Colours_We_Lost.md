# The Colours We Lost

Category: Steganography | Points: 150

## Challenge

Twenty years after the outbreak, a photograph was recovered from an abandoned survivor hideout.

Something about it feels wrong. The world may have lost its colours, but not everything has faded.

On the back of the photograph, someone had written:

*“Three words. Three colours. One destination. Remember the order: RGB.”*

Recover the words and discover the location they point to.

Submit the latitude and longitude, rounded to exactly three decimal places.

**Flag format:** `BYPASS_CTF{latitude,longitude}`

The handout is `The_Colours_We_Lost.png`, a 1920x1080 picture of two people against a dark background. It looks black and white.

## Analysis

The picture looks grey but is stored as RGB, so the three channels can differ by amounts too small to see. The note on the back points the same way: three words, three colours, in the order RGB. Each channel hides one word in its least significant bit.

## Solution

### 1. Split the channels

For every channel, build two views and stack them in one PNG. The top half is the channel minus the average of the other two, amplified 20 times. The bottom half is the lowest bit in black and white.

```python
from PIL import Image
import numpy as np
a = np.array(Image.open('The_Colours_We_Lost.png')).astype(int)
for c in range(3):
    f = a[..., c]
    df = f - (a.sum(2) - f) / 2
    r = [(df * 20 + 128).clip(0, 255), (f & 1) * 255]
    Image.fromarray(np.vstack(r).astype('uint8')).resize((1440, 1620)).save(f'c{c}.png')
```

### 2. Read the words

In the low-bit view, each channel has a black rectangle on the left with a word in white capitals:

| Channel | Word |
|---|---|
| Red | `IRONIC` |
| Green | `PARTIES` |
| Blue | `SOGGY` |

The words are drawn as pictures in the bit plane, so look at it as an image instead of extracting a byte stream.

### 3. Turn the words into a location

In RGB order the words are:

```
ironic.parties.soggy
```

Three words that point to one place look like a what3words address. That is an inference, and the coordinate lookup itself is not covered here.

## Flag

`BYPASS_CTF{51.786,-2.079}`
