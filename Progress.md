# Progress

Update this file at the end of every work session: what was done, what is next, what is blocked. Phase numbers refer to `Implementation_Plan.md`; deliverable numbers to `PROJECT_BRIEF.md`.

## Status overview

| Phase | Area | Status |
|---|---|---|
| 0 | Repo cleanup | ✅ done |
| 1 | Audit + corrected scheme (deliverables 1–3) | ✅ done (v2 accepted with default parameters) |
| 2 | C++/OpenSSL implementation + tests (7) | ✅ done: 62 checks pass |
| 3 | Benchmarks (8) | ✅ done |
| 4 | Security + performance docs, comparison (4–6) | ✅ done (comparison with 3 papers read in full) |
| 5 | Report (9) | 🟨 first full draft (`report/report.md` → `report.docx`); names and team review pending |
| 6 | Presentation (10) | 🟨 18-slide deck with speaker notes (claude.ai artifact, see log); rehearsal pending |
| 7 | OMNeT++ bonus | ✅ done (plain OMNeT++ 6.5, no Veins/SUMO) |

Legend: ⬜ not started · 🟨 in progress · ✅ done · ⛔ blocked

## Log

### 2026-12-04 (session 6)
- Comparison with published schemes (performance-analysis §6): PCPA 2018, Li et al. 2019, Li et al. 2025, read in full; operation counts, sizes and a feature table. He 2015 and Zhang 2008 could not be accessed and are left out.
- Contribution statement written (§6). References split into checked / metadata-only / to verify in Notes.md §6.
- Study guide extended (simulation, revocation, beacon fields, self-check, Q16–Q20).
- Report: full draft of all 11 sections in `report/report.md`, built to Word with `pandoc report.md -o report.docx --resource-path=.:.. --toc` (no LaTeX installed). References verified (Notes.md §6).
- Slides: 18 slides with speaker notes split PRESENTER 1 (slides 1–9, 18) / PRESENTER 2 (10–17), at https://claude.ai/artifact/1nnjCh4sY5eSpBCNrVx21r (private; downloads as .pptx or PDF). Presenter names are placeholders.

### 2026-12-03 (session 5)
- OMNeT++ 6.5.0 installed in `~/tools/omnetpp-6.5.0`. Wrote `simulation/`: Authority (RA + TA), RSU, Vehicle, Medium; every crypto operation uses the real library. Small library addition: `Verifier::expand()` and `has_tag()` (tests still 62/62).
- Ran Attacks (3 runs), Density and DensitySlowObu (20 runs each). Results and charts in `results/simulation/`.
- Results: forged 0/38,801 accepted; modified 0/9,839; replayed 18% accepted (receivers that never got the original); Sybil next-epoch beacons 5% accepted, exactly the 1 s grace in a 20 s epoch; 3/3 insiders traced, judged, revoked; the last car got the CRL 16–17 s after the report (RSU coverage 60%). Desktop CPU ≤ 3.3% at 200 cars; a 30× slower CPU saturates at 200 cars, where batching helps.
- Corrected two claims in the security analysis draft that the data contradicted (Sybil "0%", replays "only out of range"); filled all [S: …] citations with measured values. Added performance-analysis §7.
- Fixed `run_all.sh` (OMNeT++ `setenv` fails under `set -u`; uses the OMNeT++ venv for matplotlib).

### 2026-12-03 (session 4)
- Constraints: team of 2, **2 days left**, presenters know up to ZKPs. Decision: drop OMNeT++; prioritise understanding (presentation 30%).
- Wrote `docs/study-guide.md`: builds the scheme from Schnorr ZKP + Fiat–Shamir + Diffie–Hellman; requirement table; limitations; 15 likely professor questions with answers; glossary.

### 2026-12-03 (session 3)
- User accepted v2 with default parameters (separate RA, L = 300 s, Δt = 1 s, 8-byte timestamp) and asked to start and push.
- Phase 0: removed `:Zone.Identifier` files, renamed `requirementsProject.md` → `requirements_old.md`, added `.gitignore`. Work is on branch `v2`.
- Phase 2: C++17/OpenSSL 3 library `src/cppa.{hpp,cpp}` (RA, TA, Vehicle, Verifier, judge; real ECDSA for regSig and CRL). `tests/test_cppa.cpp`: 62 checks (PASS / DEMO / LIMITATION), 0 failed.
- Phase 3: `benchmarks/bench_cppa.cpp` + `benchmarks/analyze.py`; results in `results/`. Fixed a benchmark bug before publishing numbers (warm-up created duplicate issuance requests → refused → undefined read; "install" showed 0.03 µs).
- Findings from measurement: cached verify 54.6 µs ≈ one ECDSA verify; sign online 1.3 µs; **80-bit mult costs the same as a full one in OpenSSL**, so the textbook batch is slower than single verification; multi-scalar batch saves 33–35%. Operation-count model matches measurements within 4%.
- Wrote `docs/performance-analysis.md`, `results/README.md`, `benchmarks/README.md`; rewrote `README.md` for v2.

### 2026-12-03 (session 2)
- Saved the brief as `PROJECT_BRIEF.md` with the agreed changes (reference file note, comparison and test-suite deliverables, OpenSSL only, issuance channel, review checkpoint).
- Wrote `docs/audit.md`: v1 verified correct; 14 findings (2 High: TA framing, replay within Δt).
- Wrote `docs/scheme.md`: v2 with registration signature, replay cache, hedged nonce, epoch-bound pseudonyms, verifiable tracing, signed CRL, message sizes, operation counts, compliance matrix.
- Wrote `prototype/scheme_v2.py`: executes every v2 equation; 20/20 checks pass (`python3 -I prototype/scheme_v2.py`).

### 2026-12-03 (session 1)
- Reviewed the repo against the course PDF; checked v1 math numerically.
- Created `Implementation_Plan.md`, `Progress.md`, `Notes.md`.

## Next up (2-day plan)
- **Day 1:** ~~security analysis~~ ✅ → ~~comparison table~~ ✅ (verified papers only) → full report (11 sections). Team: read the study guide, run the demo, flag anything unclear.
- **Day 2 morning:** slides with speaker notes, split between 2 presenters. **Afternoon:** fixes, 2 rehearsals, Q&A drill.

## Blocked
- Nothing. Still open: deadline, group, report format, OMNeT++ decision (Notes.md §5).
