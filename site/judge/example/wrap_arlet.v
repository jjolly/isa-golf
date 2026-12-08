/* wrap_arlet.v — example submission for ISA golf.
 *
 * Wraps Arlet Ottens' verilog-6502 core (cpu.v + ALU.v, from
 * github.com/Arlet/verilog-6502, (C) Arlet Ottens, used under its
 * permissive notice) in the mandatory isa_golf_dut port contract.
 *
 * This file is part of the SUBMISSION, not the judge: everything the
 * synthesis step sees belongs to the entry. The judge's memory model
 * (TB) is outside the DUT and is not counted.
 *
 * The core expects synchronous memory: DI valid the cycle after AB —
 * exactly what the judge testbench provides.
 */

module isa_golf_dut (
    input  wire        clk,
    input  wire        reset,
    output wire [15:0] addr,
    output wire        we,
    output wire [7:0]  dout,
    input  wire [7:0]  din
);

    cpu core (
        .clk   (clk),
        .reset (reset),
        .AB    (addr),
        .DI    (din),
        .DO    (dout),
        .WE    (we),
        .IRQ   (1'b0),
        .NMI   (1'b0),
        .RDY   (1'b1)
    );

endmodule
