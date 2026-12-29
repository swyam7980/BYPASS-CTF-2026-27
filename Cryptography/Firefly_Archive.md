# Firefly Archive

Cryptography, 200 points | Author: jasuskixd

## Challenge

Two encrypted archives describe the same mutation, but their records differ. The handout includes a generator, field/key routines, two moment tables, and an encrypted flag.

## Analysis

The data is over a finite field and its quadratic extension. Each archive encodes 21 second-order jets (position, slope, curvature) through weighted power moments. One archive has been transformed by a composition of projective maps and a quadratic Cremona map. The decryption key depends on matching the jets and comparing their curvatures in a common coordinate system.

## Solution

1. Divide the published coefficients by their multinomial factors to recover the moments.
2. Build Hankel and multiplication matrices. Their rank, 63, reveals 21 local blocks of dimension three.
3. Use the commuting multiplication matrices to recover each point's coordinates, slope, and curvature in both archives.
4. Recover the quadratic coordinate map by matching points and tangent slopes, then verify it against all 21 jets.
5. Pull the transformed curvatures back, derive the key using the supplied key routine, and decrypt the flag.

## Verification

The recovered key passed the stored HMAC-SHA256 check (`MAC ok: True`).

## Flag

`BYPASS_CTF{second_order_descent_7497eb5d25611640406119fd7a02f154}`