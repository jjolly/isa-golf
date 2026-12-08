/* tb_isa_golf.v — ISA golf judge testbench.
 *
 * TRUSTED HARNESS (owned by the judge; never part of a submission).
 *
 * It instantiates the submission's top module `isa_golf_dut`, models the
 * memory system, counts cycles, and watches the mailbox.
 *
 * DUT port contract (submissions must expose exactly this module):
 *
 *   module isa_golf_dut (
 *       input  wire        clk,    // one posedge = one scored cycle
 *       input  wire        reset,  // active high, released before scoring
 *       output wire [15:0] addr,   // address bus, registered outputs expected
 *       output wire        we,     // 1 = write cycle (dout valid same cycle)
 *       output wire [7:0]  dout,   // data to memory on writes
 *       input  wire [7:0]  din     // data from memory: valid the cycle
 *                                  // AFTER addr is driven (synchronous
 *                                  // memory model, block-RAM compatible)
 *   );
 *
 * Memory map (judge-owned, not part of the submission's synthesis):
 *   $0000-$0FFF  RAM (zero page, stack, and free pages)
 *   $D000        mailbox, result hi byte
 *   $D001        mailbox, result lo byte  <- write here ends the run
 *   $F000-$FFFF  ROM (sumsquares.rom, 4 KB, vectors at $FFFA)
 *
 * Scoring: cycle 0 is the first clock edge after reset is released;
 * the score is the cycle count at the $D001 write (inclusive).
 */

`timescale 1ns/1ps

module tb;

    reg  clk = 0;
    reg  reset = 1;

    wire [15:0] addr;
    wire        we;
    wire [7:0]  dout;
    reg  [7:0]  din;

    // the submission under test
    isa_golf_dut dut (
        .clk(clk), .reset(reset),
        .addr(addr), .we(we), .dout(dout), .din(din)
    );

    // memory images
    reg [7:0] mem [0:65535];   // RAM region actually used: $0000-$0FFF
    reg [7:0] rom [0:4095];    // $F000-$FFFF

    // mailbox and run state
    reg [7:0]  mail_hi = 8'hxx, mail_lo = 8'hxx;
    reg        started = 0, done = 0;
    integer    cycles = 0;
    integer    limit = 2000000;

    // synchronous memory model + mailbox capture + cycle counting
    always @(posedge clk) begin
        if (!reset) begin
            // capture write bus
            if (we) begin
                if (addr == 16'hD000) begin
                    mail_hi <= dout;
                end else if (addr == 16'hD001) begin
                    mail_lo <= dout;
                    done    <= 1;
                end else if (addr < 16'h1000) begin
                    mem[addr] <= dout;
                end
            end
            // registered read data: valid the cycle after addr is driven
            if (addr >= 16'hF000)
                din <= rom[addr - 16'hF000];
            else if (addr < 16'h1000)
                din <= mem[addr];
            else
                din <= 8'h00;
        end
        if (!reset)
            started <= 1;
        if (started && !done)
            cycles <= cycles + 1;
    end

    // clock: 10ns period (arbitrary; cycle counts are what is scored)
    always #5 clk = ~clk;

    // watchdog: hard cycle limit
    always @(posedge clk) begin
        if (started && !done && cycles >= limit) begin
            $display("ISA_GOLF_RESULT cycles=TIMEOUT mail_hi=xx mail_lo=xx");
            $finish;
        end
    end

    initial begin
        $readmemh("sumsquares.hex", rom);
        // RAM starts zeroed
        // (only $0000-$0FFF is used by the workload; clear it explicitly)
        begin : clear_ram
            integer i;
            for (i = 0; i < 4096; i = i + 1)
                mem[i] = 8'h00;
        end
        // hold reset long enough for any reset depth
        repeat (16) @(posedge clk);
        reset = 0;
        wait (done);
        @(posedge clk); // let nonblocking mailbox updates settle
        $display("ISA_GOLF_RESULT cycles=%0d mail_hi=%02h mail_lo=%02h",
                 cycles, mail_hi, mail_lo);
        $finish;
    end

endmodule
