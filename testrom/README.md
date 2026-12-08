# Arch golf test ROM #1: sumsquares.rom

A fixed workload for scoring 6502-core implementations (and, by the same
harness contract, any other ISA): one ROM, two numbers - element count
and cycles.

## The ROM

`sumsquares.rom` (4 KB) - built and verified by `build_testrom.py`:

    /usr/bin/python3.13 build_testrom.py

Source: `sumsquares.asm`. The workload computes sum(i*i, i=1..100) with a
real 8x8->16 shift-and-add multiply subroutine per iteration, plus a
16-bit running sum with carry chains, taken/not-taken branches, and a
live JSR/RTS stack - a representative 6502 instruction mix.

## Harness contract (for any device under test)

1. Memory: ROM image at $F000-$FFFF, RAM $0000-$00FF (zero page + stack).
2. Release the core from reset (vector at $FFFC). Count cycles from the
   first fetch.
3. The program writes the result to the mailbox:
   - $D000 = result hi
   - $D001 = result lo   <- completion signal
4. PASS if $D000/$D001 = $29/$AE.
5. Score = (fabric elements) x (cycles at completion).

Golden reference (cycle-accurate Python simulation, this directory):
mailbox $29 $AE, 31,095 cycles, 9,146 instructions (3.4 avg cycles/instr).

## Scoring: performance per LUT, made objective

Three titles, one ROM:

- SMALLEST: fewest fabric elements with correct result (correctness in
  full should be gated by Klaus Dormann's 6502_functional_test, the
  community standard, since this ROM only covers a subset).
- FASTEST: fewest cycles (or highest "effective MHz" - the 6502
  community's convention of benchmark speed relative to a 1 MHz
  authentic 6502).
- ARCH GOLF (the combined metric): elements x cycles, the classic
  area-time product - lower is better. Minimizing it IS maximizing
  performance per LUT on a fixed workload.

Fabric must be pinned (LUT4/LUT6/ALM are not equivalent - the CoreScore
table shows 1.4x-3x spreads for identical logic across families); count
BRAM separately or ban it; FFs reported alongside.

## The 6502 landscape (2026, from 6502.org / project pages)

- SMALLEST practical: Arlet Ottens' verilog-6502 - 333 LUTs, 154 FFs,
  8 RAM16 blocks (Spartan-6 synthesis; <700 LUTs on Spartan-3E at
  10-MHz-6502-equivalent). Not fully cycle-exact. Runs 100+ MHz on
  modern fabrics (~230 MHz reported on premium hardware).
- FASTEST: John Kortink (Windfall)'s 65C02 cores - 200-240 MHz Fmax on
  Stratix V, ~420 effective MHz (superscalar-ish, >1 instruction/cycle
  on parts of the mix). The 65F02 (Juergen Mueller) packages an
  Arlet-based 65C02 at 100 MHz in a 6502-pin-compatible DIP.
- Era context: production NMOS 6502 topped out around 25 MHz; a
  6502-clone ASIC ran 33 MHz.

So today's frontier is roughly: smallest ~333 LUTs (cyc-exact-ish
subset), fastest ~4x a 200 MHz superscalar design. Nobody has published
the combined area-time product as a competition - that is the open
lane. First entry candidate: bring Arlet's core up on the GW2AR-18
(Tang Nano 20K, 20736 LUT4) under the verified yosys +
nextpnr-himbaechel + gowin_pack flow and score it with this ROM; the
mailbox bytes can be routed to Jumperless rows for a live readout.
