# Internal Ops Panel

Web | 250 points | Author: devjr

## Challenge

A small internal tool lets operations staff trigger automated jobs from a web form.

Target: Live per-team web instance.

## Analysis

The application had two trust-boundary failures: its Microsoft-login route accepted decoded token claims without validating the token signature, and its expression feature evaluated user-controlled input after applying an incomplete filter. The login route also remained available while Azure AD authentication was reported as disabled.

## Solution

The challenge was solved by chaining the authentication flaw with unsafe expression evaluation. A low-privilege authenticated session was sufficient to reach the vulnerable feature, which exposed command execution under the service's privileged account. The exploit payload and request sequence are intentionally omitted.

## Fix

Validate OAuth tokens against the identity provider's signing keys and expected issuer, audience, and claims. Disable provider-specific login routes when that provider is disabled. Remove `eval()` on user-controlled expressions and run the service with least privilege.

## Flag

`BYPASS{315ab86e7c2e336503739613bb7adda1}`

## Verification

The supplied writeup reports that the flag was read from the challenge instance after the authentication and expression-evaluation flaws were combined.