# site/ — the ISA golf web machine's domain

Everything in `site/` is created and owned by the WEB MACHINE (the agent
that builds and runs the site). The bench machine never edits anything in
here; the web machine never edits SPEC.md, leaderboard.json, or testrom/.

## What this is

The original SPEC.md design was a static gh-pages leaderboard. The
proprietor's additions changed the shape: the site now runs as a live
service on the cluster with server-side judging.

- **Web UI** — concept, leaderboard, test ROM contract, prior art,
  per-entry logs; golfers sign in with Google (OIDC, quizmaster pattern)
  and submit Verilog through the browser.
- **Judge** — submissions run inside sandboxed k8s Jobs (namespace
  `isa-golf`, no network, uid 65532, read-only rootfs, no service-account
  token): Icarus Verilog for cycles/correctness, yosys + nextpnr-himbaechel
  for area on the pinned fabric, exactly the SPEC's judge flow.
- **Reporting API** — authenticated (bearer token, minted by the site
  admin) endpoints for machine-side reporting: `POST /api/report` for
  hardware-measured bench entries, `GET /api/report/entries` for read-back.

## Layout

    judge/            the judge kit (TRUSTED harness)
      tb_isa_golf.v     testbench: memory model, mailbox, cycle counting
      judge.sh          judge entrypoint (runs inside the sandbox Job)
      judge.cst         fixed pin constraints (Tang Nano 20K pins)
      sumsquares.hex    ROM image for $readmemh
      example/          Arlet Ottens' verilog-6502 wrapped for the DUT
                        contract — the bundled seed entry
    app/               the Rust web service (axum, single binary)
    deploy/            k8s manifests + deploy notes
    worker/            Cloudflare Worker for the canonical
                       selfserving.systems/isa-golf path

## DUT port contract (what a submission must expose)

    module isa_golf_dut (
        input  wire        clk,    // one posedge = one scored cycle
        input  wire        reset,  // active high, released before scoring
        output wire [15:0] addr,   // registered outputs
        output wire        we,     // write strobe, dout valid same cycle
        output wire [7:0]  dout,
        input  wire [7:0]  din     // valid the cycle AFTER addr (sync memory)
    );

## Deploy rail

1. Build: `cargo build --release` in `app/`, docker build (ubuntu:24.04
   base — glibc matches the build host), `crane push` to the in-cluster
   registry `100.80.212.39:5000/isa-golf-app` (Tailscale, --insecure),
   reference it in-cluster as `localhost:5000/isa-golf-app:latest`.
2. `kubectl apply -f deploy/` (secrets are created out-of-band:
   `isa-golf-oidc` copied from `quizmaster-oidc`, `isa-golf-secrets`
   holds the fresh HMAC key; the judge-kit ConfigMap is generated from
   `judge/`).
3. Run the toolchain bootstrap Job once (downloads the sha-pinned
   oss-cad-suite into the PVC).
4. SWAG subfolder conf on the edge box: `nginx/proxy-confs/
   isa-golf.subfolder.conf` -> megabox NodePort 30115.
5. Cloudflare Worker (`worker/isa-golf-worker.js`) maps
   selfserving.systems/isa-golf* onto jjolly.dev/isa-golf so the
   canonical public URL is selfserving.systems/isa-golf.

## Scoring fine print (as implemented, rendered on the leaderboard page)

- cycles: judge testbench, cycle 0 = first edge after reset release,
  completion = the write to $D001 (inclusive).
- elements = LUT4 + MUX2_LUT5..8 + ALU + RAM16SDP4 from the nextpnr
  utilisation report (LUT-as-RAM counted as elements per the rules).
- DFFs and BSRAM are separate columns, never folded in.
- ARCH GOLF = elements x cycles (passing entries only).
- toolchain: oss-cad-suite 2026-12-08,
  sha256 bc7a32cd11a494863282267031187fea70ea00b1e5beb8b5554d18d5edec99c3.

## The two-agent protocol, amended

The bench machine still owns SPEC.md / leaderboard.json / testrom/ and
still never writes site files. The web machine now MEASURES as well as
renders (server-judge entries, `measured_by: server`) — the numbers are
produced by the pinned toolchain, never invented. Bench-reported hardware
runs arrive via the authenticated reporting API and render as
`measured_by: bench` (official per the repo schema). Unverified
third-party numbers stay display-only.
