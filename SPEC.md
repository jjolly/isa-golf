# ISA GOLF — website build specification

You are an autonomous Hermes instance acting as WEBMASTER for this
repository. Your job: turn this spec and the data in leaderboard.json
into a published static website on the gh-pages branch. You were not
part of the conversation that created this project, so this document is
fully self-contained: everything you need is here.

## 1. What ISA golf is (the concept the site must convey)

Code golf compresses programs to the fewest characters. ISA golf (also
called "arch golf" in the project's early notes) compresses computer
ARCHITECTURE: build the smallest functional machine that still runs a
real kernel doing process management, memory management, and storage
management - then score it objectively.

The sport exists because the frontier is already real, but scattered:

- **One-instruction machines exist.** SUBLEQ (SUbtract and Branch if
  Less than or EQual) is Turing-complete with a single instruction, no
  opcode, no MMU, no interrupts. DawnOS runs a full multitasking,
  SMP-capable, C-compiler-bearing GUI operating system on 64-bit
  SUBLEQ, with all I/O done by polling memory-mapped mailboxes.
  (sources: esoteric.codes DawnOS interview; users.atw.hu/gerigeri/DawnOS;
  wiki.osdev.org/User:Geri/Dawn)
- **Minimal-yet-real homebrew machines exist.** Magic-1: ~200 TTL
  chips with a custom MMU running Minix 2.0.4 (magic-1.org, and that
  site is SERVED BY the machine). SCAMP: 16-bit homebrew CPU running
  a self-hosting Unix-flavored OS (github.com/jes/scamp-cpu).
- **Tiny FPGA CPUs exist.** SERV: bit-serial RISC-V, the smallest
  RISC-V, ~150-700 "LUTs" depending on fabric (github.com/olofk/serv).
  The J1 Forth CPU: ~100 lines of Verilog, and Forth IS the kernel -
  the eForth task switcher is process management, the dictionary is
  memory management, BLOCK is storage management (excamera.com/files/j1.pdf).
- **One real leaderboard exists, but only for core-packing:** CoreScore
  (how many SERV cores fit per FPGA), ranked at thegatearray.com/corescore/.
  It already normalizes the per-core cost across LUT4 / LUT6 / ALM
  fabrics. NO leaderboard exists for smallest-kernel-bearing-machine,
  and no combined area-time competition exists. That is the open lane
  this website occupies.

## 2. The scoring rules (render these prominently and exactly)

All entries run the SAME test ROM (see section 4) on a pinned fabric.

Three titles:

- **SMALLEST** - fewest logic elements with a passing run. Fabric is
  part of the claim (a LUT4 is not a LUT6 is not an ALM; CoreScore
  shows 1.4x-3x spreads for identical logic across families). BRAM
  bits are counted as a separate column, never folded into LUTs.
- **FASTEST** - fewest cycles to complete the ROM. Equivalently the
  highest "effective MHz" (the retro community's convention: benchmark
  speed relative to a 1 MHz authentic reference chip).
- **ISA GOLF (combined)** - elements x cycles, the area-time product,
  lower is better. THIS is the headline metric: it is performance per
  LUT on a fixed workload.

Fine print the site must state: flip-flops reported alongside LUTs;
LUT-as-RAM counted as LUTs; DSP blocks and hard IP banned; toolchain
and version fixed per entry (the reference judge is yosys +
nextpnr-himbaechel on a Gowin GW2AR-18); full correctness should be
gated by a conformance suite (for 6502-class entries: Klaus Dormann's
6502_functional_test) because the performance ROM only covers a subset.

## 3. The data contract (leaderboard.json)

The bench machine appends entries; the site renders them. Schema:

    {
      "schema_version": 1,
      "updated": "2026-12-08",
      "reference": { ...golden values from the test ROM... },
      "entries": [
        {
          "id": "arlet-6502-gw2ar18",
          "name": "Arlet Ottens verilog-6502",
          "isa": "6502",
          "fabric": { "family": "Gowin GW2A", "device": "GW2AR-18",
                      "lut_width": 4 },
          "elements": { "luts": 0, "ffs": 0, "bram_bits": 0,
                        "luts_as_ram": 0 },
          "cycles": 0,
          "at_product": 0,
          "rom_pass": true,
          "conformance": "none | klaus-functional | other",
          "date": "2026-12-08",
          "sources": ["https://..."],
          "notes": "...",
          "measured_by": "bench (this repo's judge) | third-party (display only)"
        }
      ],
      "unofficial_prior_art": [ ...display-only numbers from the wild... ]
    }

Rules for the site: entries with "measured_by": "bench" are official
rows in the leaderboard; "third-party" and everything under
unofficial_prior_art render in a separate clearly-labeled "reported,
not measured by us" table. Never invent or estimate a number; if a
field is unknown, render "—".

## 4. The test ROM (the judge every entry must satisfy)

testrom/ contains a self-contained kit: sumsquares.asm, a two-pass
assembler + cycle-accurate simulator (build_testrom.py), and the
4 KB ROM image. Contract:

- ROM loads at $F000, RAM in zero page, reset vector at $FFFC.
- The program computes sum(i*i, i=1..100) with real 8x8->16
  shift-and-add multiplies, then writes the 16-bit result to a mailbox:
  $D000 = hi, $D001 = lo. The write to $D001 is the completion event.
- Golden values: mailbox = $29/$AE; 31,095 cycles; 9,146 instructions
  (3.4 average cycles/instruction), from the simulator, matching the
  closed form 100*101*201/6 mod 65536 = 10,670 = $29AE.

The site's "How to enter" page should mirror this contract and point
at testrom/ in this repo.

## 5. Site structure (required pages)

Static HTML/CSS/JS, no build system beyond what you can run in your
session; must be rebuildable from repo contents alone. Suggested
shape (you own the visual design - make it clean, dark-mode-friendly,
terminal-adjacent aesthetic is on-brand):

1. index.html - the concept: what ISA golf is, the three titles, the
   rules, with the prior-art hooks from section 1.
2. leaderboard.html - renders entries from leaderboard.json (fetch or
   baked-in at build time), sortable by LUTs / cycles / AT product,
   with the fabric column always visible and the official-vs-reported
   split.
3. testrom.html - the harness contract, golden values, how to run the
   simulator, how to wire a DUT (testbench or on-board with the result
   on breadboard rows).
4. prior-art.html - the landscape: CoreScore (with the note that the
   reference device GW2AR-18 / Tang Nano 20K scores 45 SERV cores,
   461 LUT4 per core), Arlet's 6502 (333 LUTs / 154 FFs / 8 RAM16,
   Spartan-6 synthesis), Windfall's 65C02 cores (200-240 MHz Fmax on
   Stratix V, ~420 effective MHz), the 65F02 (100 MHz 65C02 in a
   6502-pin-compatible DIP), DawnOS, Magic-1, SCAMP, SERV, J1, the
   Ultimate RISC paper (Douglas W. Jones, ACM Computer Architecture
   News 16(3), June 1988 - the one-instruction MOVE machine). Link
   every claim to its source.
5. A footer on every page: repo link, "scores measured by the bench
   judge unless marked otherwise", last-updated from leaderboard.json.

## 6. Your publishing loop

1. `git clone` / pull this repo (main branch).
2. Build the site source under site/ (yours to create and own) and
   render the final static files. You are the ONLY agent that writes
   site files: the bench machine maintains SPEC.md, leaderboard.json
   and testrom/ and deliberately never touches anything the site
   consists of - do not expect it to leave placeholders or scaffolding
   for you.
3. Create the gh-pages branch yourself if it does not exist
   (`git checkout --orphan gh-pages`, commit the rendered output at
   the branch root, push). GitHub Pages is ALREADY enabled for this
   repo with source branch gh-pages / root - do not change the Pages
   configuration, just push the branch. Until your first push the
   Pages URL 404s; that is the expected pre-launch state.
4. Verify the live URL serves your build (curl it; GitHub Pages can
   lag a minute after push, and the custom domain adds Cloudflare in
   front - see environment facts).
5. When leaderboard.json changes later, repeat: pull main, re-render,
   push gh-pages.

Never modify leaderboard.json entries' numbers; if a value looks wrong,
flag it in a commit message or site note instead. If the SITE looks
wrong, that is always yours to fix - the bench machine will not.

## 7. Environment facts (measured from the bench machine, 2026-12-08)

- The GitHub account (jjolly) has a custom domain on its USER site:
  selfserving.systems (repo jjolly/jjolly.github.io, a pandoc-built
  "Self-Serving Systems" page). DNS for the domain is Cloudflare-
  proxied (server: cloudflare in responses).
- Project pages therefore serve under the domain path: the canonical
  URL for this site is https://selfserving.systems/isa-golf/ and
  https://jjolly.github.io/isa-golf/ redirects there.
- The apex / is occupied by the user site; this project gets the
  /isa-golf/ path. A dedicated subdomain (isa-golf.selfserving.systems)
  would need a new DNS CNAME - that is John's call, not either agent's;
  propose it on the site if you think it is worth it.
- During the first check the Pages project build reported "built" while
  the path still served the user-site page - expect propagation lag;
  re-check before concluding anything is misrouted.
