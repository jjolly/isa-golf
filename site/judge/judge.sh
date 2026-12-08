#!/bin/bash
# judge.sh — ISA golf judge entrypoint.
#
# Runs INSIDE a sandboxed job container, never in the app container:
# the submission under test is untrusted Verilog.
#
# Environment:
#   KIT        judge kit directory (read-only: tb_isa_golf.v, sumsquares.hex)
#   TOOLCHAIN  oss-cad-suite root (read-only)
#   GWDEVICE   pinned fabric, e.g. GW2AR-18C
#   WORK       submission dir, read-write (default /work)
#
# Emits plain KEY=VALUE lines to $WORK/results.txt; the app parses them.
# Exit status is always 0 unless the judge itself is broken: a failing
# submission is a successful *judgement*, not a failed job.

set -o pipefail

KIT="${KIT:-/kit}"
TOOLCHAIN="${TOOLCHAIN:-/toolchain}"
GWDEVICE="${GWDEVICE:-GW2AR-LV18QN88C8/I7}"
WORK="${WORK:-/work}"
OUT="$WORK/results.txt"

# golden values for this judge kit (test ROM sumsquares v1)
GOLD_HI=29
GOLD_LO=AE

emit() { printf '%s\n' "$1" >> "$OUT"; }
judged_fail() {
    printf '%s\n' "stage=failed" >> "$OUT"
    printf 'error=%s\n' "$1" | tr -d '\n' >> "$OUT"; printf '\n' >> "$OUT"
    exit 0
}

: > "$OUT"
cd "$WORK" || judged_fail "cannot enter work dir"

# ---------------------------------------------------------------- sandbox
# oss-cad-suite environment script sets PATH and LD_LIBRARY_PATH
if [ -f "$TOOLCHAIN/environment" ]; then
    # shellcheck disable=SC1091
    . "$TOOLCHAIN/environment" || judged_fail "toolchain env broken"
else
    export PATH="$TOOLCHAIN/bin:$PATH"
fi
export HOME="$WORK/.home"
mkdir -p "$HOME" 2>/dev/null || true

for tool in iverilog vvp yosys nextpnr-himbaechel; do
    command -v "$tool" >/dev/null 2>&1 || judged_fail "toolchain missing $tool"
done

# ---------------------------------------------------------------- intake
shopt -s nullglob
files=( *.v )
[ ${#files[@]} -eq 0 ] && judged_fail "no .v files in submission"
[ ${#files[@]} -gt 16 ] && judged_fail "too many files (max 16)"

total=0
for f in "${files[@]}"; do
    sz=$(stat -c%s "$f")
    total=$(( total + sz ))
done
[ "$total" -gt 1000000 ] && judged_fail "submission exceeds 1 MB"

# ------------------------------------------------------- source screening
# Untrusted code hardening: file I/O, process, replay-data and
# sim-control tasks are banned; backtick includes are banned (files are
# provided by the submission itself, no external reads).
# Strip comments (line + block) into a screening copy; screen THAT, so
# commented-out debug code in an otherwise legal source file doesn't trip.
for f in "${files[@]}"; do
    awk 'BEGIN{inc=0} {
        line=$0
        if (inc) { if (line ~ /\*\//) { sub(/^.*\*\//,"",line); inc=0 } else { line="" } }
        if (line ~ /\/\*/) { if (line !~ /\*\//) inc=1; sub(/\/\*.*$/,"",line) }
        sub(/[[:space:]]*\/\/.*$/,"",line)
        print line
    }' "$f"
done > stripped.txt

if grep -nHE '\$(fopen|fclose|fdisplay|fwrite|fmonitor|fread|fgetc|fgets|finish|stop|system|exec|readmem[a-z]*|dumpfile|dumpvars|dumpall|dumpflush|random|getvalue|time|realtime|test\$plusargs|value\$plusargs|incdump|schedule)' stripped.txt > screen.txt 2>&1; then
    judged_fail "banned Verilog system task in source: $(head -c 240 screen.txt | tr '\n' ' ')"
fi
if grep -nHE '^\s*`include' stripped.txt >> screen.txt 2>&1; then
    judged_fail "backtick-include directives are not allowed: $(tail -c 200 screen.txt | tr '\n' ' ')"
fi

# ---------------------------------------------------------------- compile
if ! iverilog -g2005 -o sim.vvp "$KIT/tb_isa_golf.v" "${files[@]}" > compile.log 2>&1; then
    judged_fail "compile failed: $(tail -c 400 compile.log | tr '\n' ' ')"
fi
emit "stage=compiled"

# ------------------------------------------------------------------- sim
cp "$KIT/sumsquares.hex" . || judged_fail "judge kit missing sumsquares.hex"
vvp sim.vvp > sim.log 2>&1
line=$(grep -o 'ISA_GOLF_RESULT.*' sim.log | tail -n 1)
[ -z "$line" ] && judged_fail "no result line (core crashed or never wrote the mailbox)"
cycles=$(printf '%s\n' "$line" | sed -n 's/.*cycles=\([0-9]*\).*/\1/p')
mail_hi=$(printf '%s\n' "$line" | sed -n 's/.*mail_hi=\([0-9A-Fa-f]*\).*/\1/p' | tr 'a-f' 'A-F')
mail_lo=$(printf '%s\n' "$line" | sed -n 's/.*mail_lo=\([0-9A-Fa-f]*\).*/\1/p' | tr 'a-f' 'A-F')

if [ "$cycles" = "TIMEOUT" ] 2>/dev/null || grep -q 'cycles=TIMEOUT' <<<"$line"; then
    judged_fail "cycle limit exceeded (core never completed the workload)"
fi
[ -n "$cycles" ] || judged_fail "unparsable cycle count"

if [ "$mail_hi" = "$GOLD_HI" ] && [ "$mail_lo" = "$GOLD_LO" ]; then
    emit "rom_pass=true"
else
    emit "rom_pass=false"
    emit "stage=done"
    emit "cycles=$cycles"
    emit "mail_hi=$mail_hi"
    emit "mail_lo=$mail_lo"
    exit 0
fi
emit "cycles=$cycles"
emit "stage=simulated"

# ---------------------------------------------------------------- synth
if ! yosys -p "read_verilog ${files[*]}; synth_gowin -top isa_golf_dut -json dut.json" > synth.log 2>&1; then
    judged_fail "synthesis failed: $(tail -c 400 synth.log | tr '\n' ' ')"
fi
emit "stage=synthesized"

# ------------------------------------------------------------- place&route
if ! nextpnr-himbaechel --device "$GWDEVICE" --vopt family=GW2A-18C \
        --vopt "cst=$KIT/judge.cst" --json dut.json \
        --freq 27 --timing-allow-fail \
        > pnr.log 2>&1; then
    judged_fail "place&route failed: $(tail -c 400 pnr.log | tr '\n' ' ')"
fi
emit "stage=done"

# Gowin utilisation rows. Elements = all fabric logic cells:
# LUT4 + MUX2_LUT5/6/7/8 + ALU + RAM16SDP4 (LUT-as-RAM counted as elements,
# per the rules). DFFs and BSRAM are reported alongside, never folded in.
getrow() { awk -v row="$1" '/Device utilisation/{u=1;next} u && $2==row{sub(/\//,"",$3); print $3; exit}' pnr.log; }
nz() { [ -n "$1" ] && echo "$1" || echo 0; }

lut4=$(nz "$(getrow 'LUT4:')")
mux5=$(nz "$(getrow 'MUX2_LUT5:')")
mux6=$(nz "$(getrow 'MUX2_LUT6:')")
mux7=$(nz "$(getrow 'MUX2_LUT7:')")
mux8=$(nz "$(getrow 'MUX2_LUT8:')")
aluc=$(nz "$(getrow 'ALU:')")
ram16=$(nz "$(getrow 'RAM16SDP4:')")
ffs=$(nz "$(getrow 'DFF:')")
bsram=$(nz "$(getrow 'BSRAM:')")

elements=$(( lut4 + mux5 + mux6 + mux7 + mux8 + aluc + ram16 ))
[ "$elements" -gt 0 ] || judged_fail "could not parse element counts from pnr log"

# last reported max frequency (post-route value)
fmax=$(awk '/Info: Max frequency for clock/{line=$0} END{if (line) {n=split(line, a, " "); for (i=1;i<=n;i++) if (a[i] ~ /MHz/) {print a[i-1]; exit}}}' pnr.log)
[ -n "$fmax" ] && emit "fmax=$fmax"

emit "luts=$lut4"
emit "mux_lut5=$mux5"
emit "mux_lut6=$mux6"
emit "mux_lut7=$mux7"
emit "mux_lut8=$mux8"
emit "alu_cells=$aluc"
emit "ram16=$ram16"
emit "elements=$elements"
emit "ffs=$ffs"
emit "bram=$bsram"

exit 0
