; sumsquares.asm - arch golf test ROM #1 (correctness + performance)
;
; Workload: sum of i*i for i=1..100 (mod 65536), each product computed
; by a real 8x8->16 shift-and-add multiply subroutine. Exercises loads,
; stores, adds with carry chains, shifts/rotates, branches (taken and
; not), compare, JSR/RTS with a live stack - the instruction mix a
; 6502 core actually spends its cycles on.
;
; Harness contract:
;   - ROM image (4 KB) loads at $F000; RAM $0000-$0FFF; reset vector $FFFC.
;   - CPU starts at the reset vector; the harness counts cycles.
;   - The program writes the 16-bit result hi then lo to the mailbox:
;       $D000 = result hi byte
;       $D001 = result lo byte   <- completion signal
;   - Test passes if $D000/$D001 = $29/$AE (338350 mod 65536).
;   - Score = LUTs x cycles-at-completion (area-time product).

; ---- zero-page variables (RAM) ----
i    = $10        ; loop counter
sum  = $12        ; 16-bit running total (sum, sum+1)
mcd  = $14        ; 16-bit multiplicand (mcd, mcd+1)
mpr  = $16        ; 8-bit multiplier
prod = $18        ; 16-bit product (prod, prod+1)

IOHI = $D000
IOLO = $D001

  * = $F000

reset:
  sei
  cld
  ldx #$FF
  txs              ; stack at $01FF

  lda #0
  sta sum
  sta sum+1        ; sum = 0
  lda #1
  sta i            ; i = 1

loop:
  lda i
  sta mcd          ; multiplicand = i
  sta mpr          ; multiplier   = i
  jsr mul8         ; prod = i*i (16-bit)
  clc
  lda sum
  adc prod
  sta sum
  lda sum+1
  adc prod+1
  sta sum+1        ; sum += prod

  inc i
  lda i
  cmp #101         ; i > 100 ?
  bne loop

  lda sum+1
  sta IOHI         ; report hi
  lda sum
  sta IOLO         ; report lo - completion

done:
  jmp done

; ---- mul8: 8x8 -> 16 multiply.
; mcd:mcd+1 (zero-extended mcd) x mpr -> prod:prod+1
; standard shift-and-add: LSB of mpr gates the add, mcd doubles per bit.
mul8:
  lda #0
  sta mcd+1
  sta prod
  sta prod+1
  ldx #8
mul_loop:
  lsr mpr          ; next multiplier bit -> C
  bcc mul_skip
  clc
  lda mcd
  adc prod
  sta prod
  lda mcd+1
  adc prod+1
  sta prod+1       ; prod += mcd (16-bit)
mul_skip:
  asl mcd
  rol mcd+1        ; mcd <<= 1 (16-bit)
  dex
  bne mul_loop
  rts

  * = $FFFA
  .word reset      ; NMI
  .word reset      ; RESET
  .word reset      ; IRQ
