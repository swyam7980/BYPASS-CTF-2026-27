# The Forgotten Supply Cache

OSINT, 150 points

This writeup is incomplete. It covers the clues in the image, but not the final location.

## Challenge

Before the city fell, a group of survivors marked a supply cache hidden inside a storefront.

The only surviving record is this surveillance frame. Unfortunately, the name of the reference store has been obscured.

The supplies weren't hidden there, but directly across the street.

Identify the store facing the obscured storefront.

**Flag format:** `BYPASS_CTF{store_name}`

Use lowercase letters and replace spaces with underscores.

Handout: `surveillance_frame_09.png`, a street-level image with one shop sign pixelated and boxed in red.

## Analysis

The task has two parts: identify the location, then find the shop across the street from the hidden sign. The answer is the facing shop, so naming the obscured one is only the first step.

The image is not a real surveillance frame. It carries faint "2026 Google" watermarks, which points to Street View. These details help place it:

- NYPD vehicles are parked at the kerb, so the city is New York.
- A Pret sign is visible on the corner unit, to the left of the obscured shop.
- Green railings and green globe lamps mark a subway entrance directly outside the Pret.
- A yellow "TWO WAY TRAFFIC AHEAD" sign stands at the junction.
- A pale stone building is on the opposite corner of the side street.

## Solution

The clues suggest this approach:

1. Look for a Pret beside a subway entrance in New York, and match the frame in Street View.
2. Turn the view to face the other side of the street and read the sign opposite the obscured shop.
3. Write that name in lowercase with underscores for spaces.

The address, the obscured shop and the shop facing it are not covered here. That the source is Street View and the city is New York is inferred from the image.

## Flag

The flag value is not included in this writeup.
