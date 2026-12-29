# Reliquary

Pwn, 150 points | Author: devjr

## Challenge

An abandoned relic-cataloguing service guards one item that was never meant to leave its vault. The handout contains the service binary and matching runtime libraries.

## Analysis

The service uses a custom slab allocator rather than the standard allocator. A discarded relic remains referenced by a stale vault entry, creating a use-after-free condition. The allocator's free-list behavior allows the challenge program to expose unintended memory access and corruption.

## Solution

The solve combined the stale reference with allocator behavior to recover information needed to control the process. The sandbox disallows shell execution, so the successful approach retrieved the flag directly through allowed file operations. Specific allocation sequences, memory offsets, payload details, and exploit code are omitted.

## Verification

The PDF reports a successful local run using the provided runtime and a successful run against the challenge service.

## Flag

`BYPASS_CTF{sl4b_uaf_d3r1v3d_l34ks_orw_345b817a}`