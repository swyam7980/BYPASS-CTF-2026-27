# Quarantine Zone Perimeter

OSINT, 100 points

## Challenge

The picture was taken from outside the wall. Nothing on it says whose wall it is, and the sign that would have told you was cut out of the frame. But the survivors never marked their camps; they marked what stood beside them. Look past the wall, and find the one place nearby that everyone in this city could name.

Flag format: `BYPASS_CTF{CODE}`

Handout: `wowww.png`, a Google Street View capture (it has the Google watermark). It has no EXIF data and nothing appended after the image.

## Analysis

The picture shows a road in India with left-hand traffic, a pink boundary wall with a gate on the left, and a blue signboard on a post at the far right. The lettering beside the gate is too blurred to read, so the wall has to be recognised by its look.

The format `BYPASS_CTF{CODE}` leaves the kind of code open. A paid hint (50 points) said "Code = Map code", which means a Google Plus Code: the short location code shown on a Google Maps listing.

## Solution

1. The organisers are at the Army Institute of Technology (AIT) in Pune, which made Pune the first city to check.
2. A Street View match confirmed it. The wall is at the main gate of AIT, on NH 965 / Alandi Road in Dighi, at 18.607086, 73.873621.
3. The description says to look past the wall for a place nearby, so several neighbours were candidates:

   | Place | Code | Distance from the gate |
   |---|---|---|
   | Army Institute of Technology | `JV4G+Q2` | 155 m |
   | Shree Kalubai Mandir | `JV5F+V62` | about 300 m |
   | Tata Communications (VSNL) | `JV38+22` | about 1 km |
   | Dighi Hills | `JVFP+G4` | 2.2 km |

4. The accepted answer was the Plus Code on the Google Maps listing for AIT itself, `JV4G+Q2`.

`JV4F+RCQ`, the Plus Code of the gate where the camera stood, was rejected.

## Flag

```
BYPASS_CTF{JV4G+Q2}
```
