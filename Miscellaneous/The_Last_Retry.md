# The Last Retry

Miscellaneous, 200 points | Author: jasuskixd

## Challenge

Complete 24 timed gesture-recognition rounds using a webcam.

## Analysis

The browser performs gesture recognition and submits landmark data to the service rather than sending camera video. The challenge's response exposes round information that the interface hides in some modes. This design makes the server's validation depend on client-controlled data.

## Solution

The solve inspected the client-side recognition flow and confirmed that the submitted landmarks were not independently validated against camera input on the server. Synthetic inputs matching the expected gesture rules were sufficient to complete the rounds. The automation and request sequence are omitted.

## Verification

The PDF reports that the service returned the flag within the 88-second limit and that a second run returned the same result.

## Fix

Do not treat client-computed sensor or landmark values as proof of physical input. Perform validation server-side and consider anti-spoofing requirements for competitive use.

## Flag

`BYPASS_CTF{e2621e83763cad62ce2ae36f6c51}`