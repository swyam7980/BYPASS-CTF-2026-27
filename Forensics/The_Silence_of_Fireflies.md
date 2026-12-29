# The Silence of Fireflies

Category: Forensics. Points: 150.

## Challenge

September 26, 2033 — Pittsburgh Quarantine Zone

A FEDRA patrol recovered a damaged radio receiver from an abandoned Firefly safehouse. Inside its memory were three fragments of a transmission intercepted hours before the entire outpost went silent.

The operator assigned to decipher the transmission reported success. Six hours later, his entire squad was found dead.

Among his belongings was a bloodstained page torn from his journal.

> “They knew we were listening.”

The Fireflies were trying to tell us something. Find out what it was before another patrol is sent out.

`The_Silence_of_Fireflies.zip` contains `Transmission_01.wav`, `Transmission_02.wav` and `Transmission_03.wav`, 24 kHz mono 16-bit recordings of equal length.

## Analysis

There are two signals in the audio. The loud one is a keyed tone at about 700 Hz that looks like Morse; the flag does not depend on it. Above it, much quieter, is text drawn into the spectrogram.

The three recordings are consecutive pieces of one transmission. Letters are cut at the file boundaries, so join the files first.

## Solution

### 1. Draw the spectrogram

```python
import numpy as np
from PIL import Image
from scipy.signal import spectrogram
x = np.concatenate([np.frombuffer(open(f'Transmission_0{i}.wav', 'rb').read()[44:], '<i2') for i in (1, 2, 3)]).astype(float)
F, T, Z = spectrogram(x, 24000, nperseg=512, noverlap=256)
z = np.log10(Z + 0.001)[::-1]
z = z - np.percentile(z, 5)
z = np.clip(z / np.percentile(z, 99.0), 0, 1)
im = Image.fromarray((z * 255).astype('u1'))
h = im.height
im.crop((0, int(h * 0.3), im.width, int(h * 0.83))).resize((1900, 480), Image.LANCZOS).save('text.png')
```

The cropped band shows two lines of 16 and 11 symbols in a decorative, rune-like font.

### 2. Read the symbols

The known prefix `BYPASSCTF` gives the shapes of B, Y, P, A, S, C, T and F, and the rest follows:

```
BYPASSCTFYOUCANT
RUSTSPECTRO
```

### 3. Check the second line

Some letters are easy to misread. Cut the image into equal cells and correlate each symbol in line two with every symbol in line one, allowing small shifts. This confirms the letters that appear in both lines, such as U, S, T, P, C and O. R and E appear only in the second line, so they are read from their shape and the context.

```python
from scipy.ndimage import gaussian_filter
F, T, Z = spectrogram(x, 24000, nperseg=512, noverlap=384)
z = gaussian_filter(np.log10(Z + 0.001), 1.5)[::-1]
H, W = z.shape
g = (z > 0.2).astype(float)
c = W * 115.6 / 1900
x0 = W * 32 / 1900
r1 = int(H * 215 / 700)
r2 = int(H * 400 / 700)
h = int(H * 170 / 700)

def cell(r, k):
    return g[(r1, r2)[r]:(r1, r2)[r] + h, int(x0 + k * c):int(x0 + k * c) + int(c)]

def sim(a, bb):
    best = 0
    for dy in range(-12, 13):
        for dx in range(-6, 7):
            best = max(best, np.corrcoef(a[14:-14, 8:-8].ravel(), np.roll(np.roll(bb, dy, 0), dx, 1)[14:-14, 8:-8].ravel())[0, 1])
    return best
t = 'BYPASSCTFYOUCANT'
u = 'RUSTSPECTRO'
for k in range(11):
    s = sorted(((round(sim(cell(1, k), cell(0, j)), 2), t[j] + str(j)) for j in range(16)), reverse=True)[:3]
    print(u[k], s)
```

The text runs on across the line break: `BYPASS CTF YOU CAN TRUST SPECTRO`. The braces and underscores come from the flag format and the word breaks.

## Flag

```
BYPASS_CTF{YOU_CAN_TRUST_SPECTRO}
```
