# Greedy Admins?

Category: OSINT | Points: 150

## Challenge

Everything at the last checkpoint has a price, and the traders swear the admins are the ones who keep the till.

| Price- You get |

| 05 - a hint |
| 10 -an accurate hint |
| 20 - the flag |

aybe they are greedy. Maybe the till has been empty all along, and all they ever wanted was for you to look up from it.

What leaves your hand does not come back. What you give is yours to choose, and if you give, sign it with the name of your people.

Have you missed anythingg???

Every trader gives a discount to the ones who look at what already sits in front of them. A screen is not only a window. Ask what it is made of.

Mind the name. A name that is spoken aloud is never the same as a name that is carried away. The username must not be ignored, yet the owner of this one would rather you forgot the part of him that was handed down from his family, and the road that starts where the name ends belongs to what you carry out as much as the name itself does. Add nothing, change nothing, take away only what he asks to be forgotten.

Note-Money is non-refundable...

The handout is `send_money_get_flag.jpeg`: a label reading `singh.make.me.richh@fam` above a large QR code with a bird logo, over a photo of a closed shop shutter. The image is not reproduced here because the code is a live payment QR. **No payment is needed to solve this. Do not scan the code with a payment app.**

## Solution

### 1. Check the image

The file has no EXIF, XMP or comment segment and nothing appended after the JPEG end marker. The QR is light on dark, so invert and threshold it before decoding it offline:

```python
import cv2
im = cv2.imread('send_money_get_flag.jpeg')
g = 255 - cv2.cvtColor(im, cv2.COLOR_BGR2GRAY)
_, t = cv2.threshold(g, 128, 255, 0)
print(repr(cv2.QRCodeDetector().detectAndDecode(t)[0]))
```

It decodes to a UPI payment link whose only parameter is the payee address, the same `singh.make.me.richh@fam` as on the label. There is no hidden note or amount.

### 2. Apply the description to the username

The price table is bait. "Look at what already sits in front of them" and "Mind the name" say that the username itself is the data, and the last paragraph says how to edit it:

| Sentence | Reading |
|---|---|
| "The username must not be ignored" | The flag is built from the username. |
| "forgot the part of him that was handed down from his family" | Remove the surname, `singh`. |
| "the road that starts where the name ends belongs to what you carry out" | Keep what follows the name: `@fam`. |
| "Add nothing, change nothing, take away only what he asks to be forgotten" | Keep the dots, the lowercase and the double `h`. |

```text
singh.make.me.richh@fam      username from the label and the QR
make.me.richh@fam            surname removed, with its separator dot
```

This mapping is an interpretation. The one judgement call is the dot after `singh`, treated here as a separator that goes with the surname. The "screen" clue was not needed for this reading, and what it refers to is unresolved.

## Flag

```
BYPASS_CTF{make.me.richh@fam}
```

This is the best-fitting reading and not a confirmed string. The two alternatives were `BYPASS_CTF{.make.me.richh@fam}` (removes only the letters `singh`) and `BYPASS_CTF{make.me.richh}` (drops the handle, which conflicts with the "road" sentence).
