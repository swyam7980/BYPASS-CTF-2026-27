# Cuttlefish

Pwn, 100 points

## Challenge

> A small virtual machine runs whatever program you feed it. There is no shell to pop here — read the flag out of /flag.txt on the server.

Handout: `cuttlefish-handout.tar.gz`. Target: `nc 20.207.193.56 9103`.

## Files

- `cuttlefish-handout.tar.gz`, unpacked into `extracted/`:
  - `cuttlefish`: the service, an x86-64 ELF.
  - `libc.so.6`, `ld-linux-x86-64.so.2`: the runtime it is served with (`README.txt` gives the local run command).
  - `cuttlefish.i64`: an IDA database from the static analysis.
- `work/dis.txt`: objdump disassembly of the binary.
- `work/an.py`: prints the opcode jump table entries that are not the default handler, the libc version string, and the offsets of a few libc symbols and gadgets.
- `solve.py`: an exploit script left from the analysis (see below).

**Status: partial.** The full solve is not recorded in this folder, and no flag is recorded for this challenge. `PROGRESS.md` lists it as static analysis only.

## Analysis

What the files show:

- The program reads a length-prefixed bytecode program from stdin (the length check against `0x7ff` is at `0x16fd` in `dis.txt`) and interprets it. Opcodes are dispatched through a jump table at `0x2004`. `an.py` lists the opcodes that have their own handler.
- Before it runs the program, the binary installs a seccomp filter (`seccomp_init`, fourteen `seccomp_rule_add` calls, `seccomp_load`, from `0x1534` to `0x16c7`). According to the notes in `solve.py`, `execve` is blocked while `open`/`read`/`write` are allowed. That fits the description's "no shell to pop".
- **The bug**, as written in the `solve.py` docstring: the scratch memory load and store opcodes (`0x30` and `0x31`, "r = mem[reg]" and "mem[reg] = r") never bound-check the register index. The `mem[]` array is on the stack, so these two opcodes give relative read and write access to the stack frame around it, including the canary and saved return addresses. `PROGRESS.md` sums this up as an "unchecked register index in scratch load and store ops".

## Solution

The full solve is not recorded in this folder.

`solve.py` describes the approach it takes, and only at this level of detail: use the out-of-bounds load to read a libc return address from the stack, compute addresses inside the VM program, and use the out-of-bounds store to replace the VM function's return address with an open/read/write chain for `/flag.txt`, since seccomp rules out a shell. The script supports a local run (through WSL) and a remote mode. Nothing in the folder shows it being run against the server or producing output.

## Flag

Not recorded.

## Verification and dead ends

- Verified from the files: the seccomp setup and the jump-table dispatch are visible in `work/dis.txt`, and the libc build string and symbol offsets come from `work/an.py`.
- Not verified: the unchecked index and the stack slot layout come only from the `solve.py` comments. This writeup does not independently confirm them from the disassembly.
- No flag, log or server output is stored, so whether the approach works is unknown.
