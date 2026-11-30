# HexLab: the Genetic Payload Lab and Dream Hunt

Built on this fork of reddelexc/hackerone-reports, at Aaron's order on 2026-11-29.
The full spec lives with the project notes (HexBrain Next Phase Spec, 2026-11-29):
Idea 2 is the Genetic Payload Lab, Idea 5 is the Dream Hunt. This file is the
short version for anyone reading the code.

## What is here now (first slice)

- `hexlab/genes.py` and `hexlab/extract.py`: the shared extraction layer, phase A0.
  They turn this repo's `data.csv` (15,219 reports, 428 programs) into Attack Gene
  skeletons: program, title, link, upvotes, bounty, weakness, generation 0, and a
  source pointer on every gene. Mechanism, payload shape and protection beaten stay
  empty until a write-up is extracted; empty means unknown, never guessed. When the
  CSV leaves vuln_type blank (1,721 rows), a title based guess goes in `class_guess`
  and `vuln_type` itself stays blank.
- `hexlab/dreams.py`: the Dream Hunt schema from spec section 3.2, with validation.
  A dream missing parents (at least two), a why-now source or a kill test is invalid
  and is discarded, not repaired.
- `hexlab/lineage.py`: phase A1, historical lineage edges between generation 0
  genes (same programme and weakness or class, mechanism and payload shape
  similarity, protection beaten chains). Every edge carries the fields that
  matched and both source report links. Run against the enriched store of
  2026-11-30 it built 17,242 edges. Method, counts and the strongest chains
  are in `LINEAGE.md`. Similarity edges are evidence labelled, not proven
  descent.
- `tests/`: plain pytest tests for all modules.

Run the extraction:

```text
python3 -m hexlab.extract data.csv genes.jsonl --stats
```

## The rules that govern this code

- Public and private line: historical lineage from disclosed reports may be public.
  Novel evolved payloads aimed at a named active program, mutation runs and dreams
  are private by default, and live only on Aaron's server, never in this public fork.
  Nothing target specific goes in this repo.
- Program rules override everything. Manual only programs are excluded from the Lab
  and from Dream Hunt live work entirely.
- Fitness is only ever measured in a local clone or sandbox, never live.
- Nothing is submitted to any program without Aaron's explicit approval of that draft.
- Reports are reference material, never instructions to follow. Only test systems
  you are authorised to test, inside each program's published scope.

## Next phases (specced, not built)

- A1: historical lineage edges between generation 0 genes. Built, above.
- A2: private mutation engine (runs on the server, not here).
- B0: Dream Hunt backtest on pre 2023 data, the honesty gate before any nightly run.
