# Obelisk

Pwn, 100 points

## Challenge

> It executes the program you send it, one instruction at a time. The flag is at /flag.txt on the server.

Handout: `obelisk-handout.tar.gz`. Target: `nc 20.207.193.56 9104`.

## Files

- `obelisk-handout.tar.gz`, unpacked into `extracted/`:
  - `obelisk`: the service (x86-64, PIE, full RELRO, stripped, according to `README.txt`).
  - `libc.so.6`, `ld-linux-x86-64.so.2`: the matching runtime.
  - `README.txt`: the input format is a 4-byte little-endian length followed by that many bytes of program.
  - `obelisk.i64`: an IDA database from the static analysis.
- `work/g.py`: prints the libc version, the offsets of a few libc symbols (`read`, `write`, `open`, `environ`, ...) and a gadget census.
- `solve.py`: an exploit script left from the analysis (see below).

**Status: partial.** The full solve is not recorded in this folder, and no flag is recorded for this challenge. `PROGRESS.md` lists it as static analysis only.

## Analysis

What the files show, mostly from the comments in `solve.py`:

- The service is a bytecode VM. Each instruction is 4 bytes, and the opcode byte is XORed with `0x5a`. There are opcodes to create an object, store into it and load from it, an 8-byte immediate move, and 8-byte output and input on a register.
- Objects keep their data inline in `.bss`, with 64 bytes of storage each.
- **The bug**: opcode 1 (new inline object) takes the object size from a register with no upper bound. With a size of `-1`, the bounds check in the store and load opcodes (3 and 4) no longer limits anything, so they read and write at any offset from the object's `.bss` storage. `PROGRESS.md` sums it up the same way: the object size taken from a register is not checked against the 0x40-byte storage.
- `solve.py` also says that seccomp blocks `execve` but allows open/read/write.

## Solution

The full solve is not recorded in this folder.

The `solve.py` docstring outlines its plan: turn the relative read into a PIE leak, then a libc leak through the GOT, then a stack leak through `environ`; find the VM's saved return address on the stack; and overwrite it with an open/read/write chain for `/flag.txt`. The script has local and `REMOTE` modes (pwntools). Nothing in the folder shows it being run against the server or producing output.

## Flag

Not recorded.

## Verification and dead ends

- Verified from the files: the input format (`README.txt`) and the libc symbol and gadget offsets (`work/g.py`).
- Not verified: the opcode encoding, the 64-byte object size and the missing size check come only from the comments and constants in `solve.py`. This writeup does not confirm them independently from the binary.
- No flag, log or server output is stored, so whether the approach works is unknown.
