# firefly pager

Hardware | 150 points

## Challenge

A courier's pager was pulled off a body at a checkpoint. Its firmware still boots, still "transmits", and the Fireflies clearly trusted it with something. One routine inside produces the device's one-time code. Another routine, sitting right next to it and just as polished, produces nothing that is ever sent anywhere -- but it looks exactly like the real thing if you stop reading too early.

Find the code that is actually reached from reset, not the code that merely compiles.

Target: handout/firefly_pager.bin -- a raw ARM Cortex-M0 (Thumb) firmware image, no OS, no symbols. Load address 0x0. There is no real hardware: reverse it statically, or emulate it (Ghidra + emulator, or Unicorn). If you emulate: the device "sends" its output by writing one byte at a time to address 0x40000000.

Handout: handout.zip -> save as firefly_pager.zip

Flag format: `BYPASS_CTF{...}`

## Files

| File | What it is |
|---|---|
| `firefly_pager.zip` | Handout archive |
| `firefly_pager.bin` | The firmware inside it, 417 bytes of raw Cortex-M0 Thumb code and data |

## Analysis

A Cortex-M image starts with its vector table. The first word is the initial stack pointer, 0x20004000. The second is the reset handler, 0x9, which means Thumb code at 0x8. That handler branches to `main` at 0xf8.

`main` puts the seed 0xDEC0AD42 on the stack and calls two routines:

| Address | Role | What it does |
|---|---|---|
| 0x78 | decoy | XORs 28 bytes at 0x164 with 0x18 and leaves the result in a stack buffer |
| 0x98 | real | Builds a 33-byte keystream with ChaCha-style add, XOR and rotate steps |

`main` XORs the keystream with the table at 0x180 and writes the result to 0x40000000, the transmit address given in the description. The decoy's buffer is never read or sent.

The decoy does run. Checking whether a function is called is therefore not enough. What matters is whether its output reaches the transmit register.

## Solution

Emulation avoids having to reimplement the keystream. The script loads the image at 0, maps RAM and the output page, and hooks memory writes. The stack pointer and entry address come from the vector table. The bytes collected by the write hook are the flag.

The script needs Unicorn and Capstone. With `-v` it also prints the decoy text and a disassembly in which the executed instructions are marked.

```python
# usage: python solve.py firefly_pager.bin [-v]
import sys
from unicorn import *
from unicorn.arm_const import *
from capstone import *
d = open(sys.argv[1], 'rb').read()
sp, rst = (int.from_bytes(d[:4], 'little'), int.from_bytes(d[4:8], 'little'))
u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
u.mem_map(0, 0x10000)
u.mem_write(0, d)
u.mem_map(0x20000000, 0x10000)
u.mem_map(0x40000000, 0x1000)
out = bytearray()
seen = set()
u.hook_add(UC_HOOK_MEM_WRITE, lambda uc, t, a, s, v, x: out.append(v & 255) if a == 0x40000000 else None)
u.hook_add(UC_HOOK_CODE, lambda uc, a, s, x: seen.add(a))
u.reg_write(UC_ARM_REG_SP, sp)
u.emu_start(rst, 0xffff0, count=200000)
print('TX:', bytes(out))
print('decoy 0x78..0x94 executed:', any((0x78 <= a < 0x94 for a in seen)))
if '-v' in sys.argv:
    e = d[0x164:0x180]
    for k in range(256):
        p = bytes((c ^ k for c in e))
        if all((32 <= c < 127 for c in p)) and b'{' in p:
            print('decoy xor', hex(k), p)
    for i in Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS).disasm(d[8:0x164], 8):
        print(hex(i.address), '*' if i.address in seen else ' ', i.mnemonic, i.op_str)
```

## Flag

`BYPASS_CTF{F0LLOW_THE_C4LL_GR4PH}`

## Verification and dead ends

The flag is what the firmware writes to 0x40000000 when it is emulated from its real reset vector. The static reading agrees: the keystream and the table at 0x180 are both 33 bytes, the length of the flag.

The decoy is `BYPASS_CTF{WR0NG_D3C0Y_PATH}`. It comes from the 28 bytes at 0x164 with a single-byte XOR, so a brute-force XOR over the image finds it quickly. It has the right format but is never transmitted.

