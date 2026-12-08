#!/usr/bin/env python3
"""build_testrom.py - assemble sumsquares.asm, emit sumsquares.rom, and
verify it by cycle-accurate simulation.

Usage: python3 build_testrom.py  (run from the testrom/ directory)

The ROM image is 4 KB (memory $F000-$FFFF, vectors at $FFFA-$FFFF).
A hardware testbench (or board harness) loads it at $F000, releases the
core from reset, counts cycles until the store to $D001, and compares
the $D000/$D001 mailbox against the simulated golden values below.

The simulator implements the exact opcode subset the ROM uses, with
documented 6502 cycle counts including taken-branch and branch
page-crossing penalties."""

import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# (mnemonic, mode) -> (opcode, cycles)
OPCODES = {
    ("sei", "imp"): (0x78, 2), ("cld", "imp"): (0xD8, 2),
    ("clc", "imp"): (0x18, 2),
    ("txs", "imp"): (0x9A, 2), ("tax", "imp"): (0xAA, 2),
    ("rts", "imp"): (0x60, 6), ("inx", "imp"): (0xE8, 2),
    ("dex", "imp"): (0xCA, 2), ("nop", "imp"): (0xEA, 2),
    ("lda", "imm"): (0xA9, 2), ("ldx", "imm"): (0xA2, 2),
    ("adc", "imm"): (0x69, 2), ("cmp", "imm"): (0xC9, 2),
    ("lda", "zp"): (0xA5, 3), ("sta", "zp"): (0x85, 3),
    ("stx", "zp"): (0x86, 3), ("adc", "zp"): (0x65, 3),
    ("inc", "zp"): (0xE6, 5), ("cmp", "zp"): (0xC5, 3),
    ("asl", "zp"): (0x06, 5), ("lsr", "zp"): (0x46, 5),
    ("rol", "zp"): (0x26, 5),
    ("lda", "abs"): (0xAD, 4), ("sta", "abs"): (0x8D, 4),
    ("jmp", "abs"): (0x4C, 3), ("jsr", "abs"): (0x20, 6),
}
BRANCHES = {"bcc": 0x90, "bcs": 0xB0, "bne": 0xD0, "beq": 0xF0}
SIZES = {"imp": 1, "imm": 2, "zp": 2, "abs": 3, "rel": 2}


def parse_val(tok, syms):
    """'$FF' hex, '101' decimal, 'label' or 'label+N'."""
    tok = tok.strip()
    m = re.match(r"^(\$[0-9A-Fa-f]+|\d+|[A-Za-z_][\w]*)(?:\s*\+\s*(\d+))?$", tok)
    if not m:
        raise SyntaxError(f"bad operand: {tok!r}")
    base = m.group(1)
    if base.startswith("$"):
        v = int(base[1:], 16)
    elif base.isdigit():
        v = int(base)
    else:
        if base not in syms:
            raise SyntaxError(f"undefined symbol: {base}")
        v = syms[base]
    if m.group(2):
        v += int(m.group(2))
    return v


def parse_lines(text):
    out = []
    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.split(";")[0].strip()
        if not line:
            continue
        out.append((ln, line))
    return out


def assemble(text):
    syms, rom = {}, bytearray(0x10000)
    origin, maxaddr = 0xF000, 0
    # pass 1: symbols + sizes
    pc = origin
    for ln, line in parse_lines(text):
        m = re.match(r"^(\*|\.org)\s*=\s*(\S+)$", line)
        if m:
            pc = parse_val(m.group(2), syms)
            continue
        m = re.match(r"^([A-Za-z_][\w]*)\s*=\s*(\S+)$", line)
        if m:
            syms[m.group(1)] = parse_val(m.group(2), syms)
            continue
        m = re.match(r"^([A-Za-z_][\w]*):\s*(.*)$", line)
        label, rest = (m.group(1), m.group(2).strip()) if m else (None, line)
        if label is not None:
            syms[label] = pc
        if not rest:
            continue
        if rest.startswith(".word"):
            for tok in rest[len(".word"):].split(","):
                pc += 2
            continue
        toks = rest.split(None, 1)
        mn, op = toks[0].lower(), (toks[1] if len(toks) > 1 else "")
        if mn in ("jmp", "jsr"):
            mode = "abs"
        elif mn in BRANCHES:
            mode = "rel"
        elif op.startswith("#"):
            mode = "imm"
        elif not op:
            mode = "imp"
        else:
            v = parse_val(op, syms)
            mode = "zp" if v <= 0xFF and (mn, "zp") in OPCODES else "abs"
        pc += SIZES[mode]
    # pass 2: emit
    pc = origin
    for ln, line in parse_lines(text):
        m = re.match(r"^(\*|\.org)\s*=\s*(\S+)$", line)
        if m:
            pc = parse_val(m.group(2), syms)
            continue
        m = re.match(r"^([A-Za-z_][\w]*)\s*=\s*(\S+)$", line)
        if m:
            continue
        m = re.match(r"^([A-Za-z_][\w]*):\s*(.*)$", line)
        rest = (m.group(2).strip() if m else line)
        if not rest:
            continue
        if rest.startswith(".word"):
            for tok in rest[len(".word"):].split(","):
                rom[pc:pc + 2] = parse_val(tok, syms).to_bytes(2, "little")
                pc += 2
            continue
        toks = rest.split(None, 1)
        mn, op = toks[0].lower(), (toks[1] if len(toks) > 1 else "")
        if mn in ("jmp", "jsr"):
            mode = "abs"
        elif mn in BRANCHES:
            mode = "rel"
        elif op.startswith("#"):
            mode = "imm"
        elif not op:
            mode = "imp"
        else:
            v = parse_val(op, syms)
            mode = "zp" if v <= 0xFF and (mn, "zp") in OPCODES else "abs"
        if mode == "rel":
            target = parse_val(op, syms)
            rel = target - (pc + 2)
            if not -128 <= rel <= 127:
                raise SyntaxError(f"line {ln}: branch out of range ({rel})")
            rom[pc] = BRANCHES[mn]
            rom[pc + 1] = rel & 0xFF
        else:
            opc, _ = OPCODES[(mn, mode)]
            rom[pc] = opc
            if mode in ("imm", "zp"):
                rom[pc + 1] = parse_val(op.lstrip("#"), syms) & 0xFF
            elif mode == "abs":
                rom[pc + 1:pc + 3] = parse_val(op, syms).to_bytes(2, "little")
        pc += SIZES[mode]
        maxaddr = max(maxaddr, pc)
    return rom, maxaddr


class CPU:
    """Cycle-accurate sim of the opcode subset used by sumsquares.asm."""

    def __init__(self, rom):
        self.mem = bytearray(0x10000)
        self.mem[0xF000:0x10000] = rom[0xF000:0x10000]
        self.a = self.x = 0
        self.s = 0
        self.pc = self.mem[0xFFFC] | (self.mem[0xFFFD] << 8)
        self.c = self.z = self.n = False
        self.cycles = 0
        self.mail = {}          # mailbox writes: addr -> value
        self.done = False
        self.ops = 0
        self._dec = {op: (mn, mode, cy) for (mn, mode), (op, cy) in OPCODES.items()}
        for mn, op in BRANCHES.items():
            self._dec[op] = (mn, "rel", 2)

    def _push(self, v):
        self.mem[0x100 + self.s] = v & 0xFF
        self.s = (self.s - 1) & 0xFF

    def _pop(self):
        self.s = (self.s + 1) & 0xFF
        return self.mem[0x100 + self.s]

    def _setnz(self, v):
        self.z = (v & 0xFF) == 0
        self.n = bool(v & 0x80)

    def step(self):
        opc = self.mem[self.pc]
        mn, mode, cy = self._dec[opc]
        self.ops += 1
        if mode == "imp":
            self.pc += 1
        elif mode == "imm":
            v = self.mem[self.pc + 1]
            self.pc += 2
        elif mode == "zp":
            a = self.mem[self.pc + 1]
            self.pc += 2
        elif mode == "abs":
            a = self.mem[self.pc + 1] | (self.mem[self.pc + 2] << 8)
            self.pc += 3
        elif mode == "rel":
            rel = self.mem[self.pc + 1]
            if rel > 127:
                rel -= 256
            base = self.pc + 2
            target = (base + rel) & 0xFFFF
            taken = (self.c if mn in ("bcc", "bcs") else self.z)
            taken = (not taken) if mn in ("bcc", "bne") else taken
            if taken:
                cy += 1
                if (base & 0xFF00) != (target & 0xFF00):
                    cy += 1
                self.pc = target
            else:
                self.pc = base
            self.cycles += cy
            return
        if mn == "lda":
            self.a = self.mem[a] if mode == "zp" or mode == "abs" else v
            self._setnz(self.a)
        elif mn == "ldx":
            self.x = v if mode == "imm" else self.mem[a]
            self._setnz(self.x)
        elif mn in ("sta", "stx"):
            w = self.a if mn == "sta" else self.x
            if mode == "zp":
                self.mem[a] = w
            else:
                self.mem[a] = w
                if a in (0xD000, 0xD001):
                    self.mail[a] = w
                    if a == 0xD001:
                        self.done = True
        elif mn == "tax":
            self.x = self.a
            self._setnz(self.x)
        elif mn == "txs":
            self.s = self.x
        elif mn == "clc":
            self.c = False
        elif mn == "cld" or mn == "sei" or mn == "nop":
            pass
        elif mn == "adc":
            src = v if mode == "imm" else self.mem[a]
            t = self.a + src + (1 if self.c else 0)
            self.c = t > 0xFF
            self.a = t & 0xFF
            self._setnz(self.a)
        elif mn == "cmp":
            src = v if mode == "imm" else self.mem[a]
            t = (self.a - src) & 0x1FF
            self.c = self.a >= src
            self._setnz(t & 0xFF)
        elif mn == "inc":
            self.mem[a] = (self.mem[a] + 1) & 0xFF
            self._setnz(self.mem[a])
        elif mn in ("inx", "dex"):
            self.x = (self.x + (1 if mn == "inx" else -1)) & 0xFF
            self._setnz(self.x)
        elif mn == "asl":
            self.c = bool(self.mem[a] & 0x80)
            self.mem[a] = (self.mem[a] << 1) & 0xFF
            self._setnz(self.mem[a])
        elif mn == "lsr":
            self.c = bool(self.mem[a] & 1)
            self.mem[a] = self.mem[a] >> 1
            self._setnz(self.mem[a])
        elif mn == "rol":
            nc = bool(self.mem[a] & 0x80)
            self.mem[a] = ((self.mem[a] << 1) | (1 if self.c else 0)) & 0xFF
            self.c = nc
            self._setnz(self.mem[a])
        elif mn == "jmp":
            self.pc = a
        elif mn == "jsr":
            self._push((self.pc - 1) & 0xFF)
            self._push((self.pc - 1) >> 8)
            self.pc = a
        elif mn == "rts":
            hi = self._pop()
            lo = self._pop()
            self.pc = ((hi << 8) | lo) + 1
        else:
            raise RuntimeError(f"unimplemented: {mn}/{mode}")
        self.cycles += cy


def main():
    src = (HERE / "sumsquares.asm").read_text()
    rom, maxaddr = assemble(src)
    image = bytes(rom[0xF000:0x10000])
    (HERE / "sumsquares.rom").write_bytes(image)

    cpu = CPU(rom)
    limit = 5_000_000
    while not cpu.done and cpu.cycles < limit:
        cpu.step()
    hi = cpu.mail.get(0xD000)
    lo = cpu.mail.get(0xD001)
    expect = (338350) & 0xFFFF
    got = (None if hi is None or lo is None else (hi << 8) | lo)
    print(f"ROM image   : {len(image)} bytes ($F000-$FFFF), vectors at $FFFA")
    print(f"instructions: {cpu.ops} executed")
    print(f"mailbox     : $D000=${hi:02X} $D001=${lo:02X}"
          f"  (expected ${expect >> 8:02X}${expect & 0xFF:02X})")
    print(f"cycles      : {cpu.cycles}")
    ok = got == expect
    print("RESULT      : PASS" if ok else f"RESULT      : FAIL (got {got})")
    if not ok or cpu.cycles >= limit:
        sys.exit(1)


if __name__ == "__main__":
    main()
