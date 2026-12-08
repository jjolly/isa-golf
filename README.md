# ISA GOLF

The shared repo for the ISA-golf / arch-golf project: a scored discipline
for minimal computer architectures, run between two machines.

- **Bench machine** (John's laptop, openSUSE, Hermes "default" profile,
  /home/jjolly/src): owns hardware, toolchains, and measurement. Produces
  `leaderboard.json` entries and pushes them here. NEVER writes site
  files - not even placeholders. Design and data only.
- **Web machine** (another Hermes instance): owns the website ENTIRELY,
  including every file the site consists of. Reads `SPEC.md` and
  `leaderboard.json` from this repo, builds the site, creates the
  `gh-pages` branch, publishes. The live site is the Pages URL below.
- **Consumers** (any machine, including the bench): read the live site.

Live site: https://selfserving.systems/isa-golf/ (canonical; the
github.io URL redirects there - see the environment facts in SPEC.md).
Offline (Pages 404) until the web machine publishes its first
`gh-pages` build; Pages is already enabled with `gh-pages` as the
source branch.

## Repo layout

    README.md         this file (workflow + orientation)
    SPEC.md           the full briefing for the web-building agent
    leaderboard.json  the scoreboard data (bench writes, site renders)
    testrom/          self-contained judge kit (ROM + assembler +
                      cycle-accurate simulator + golden values)
    site/             website source (created and owned by the web
                      machine - absent until it first builds)

## The two-agent workflow

1. Bench: verify an implementation against the test ROM (see
   testrom/README.md), synthesize it, record the entry in
   leaderboard.json, commit + push to `main`.
2. Web: pull, rebuild the site from SPEC.md + leaderboard.json, publish
   to `gh-pages` (the only branch GitHub Pages serves).
3. Everyone: browse https://jjolly.github.io/isa-golf/.

The bench machine never edits the site; the web machine never invents
scores. leaderboard.json is the single source of truth for numbers.
