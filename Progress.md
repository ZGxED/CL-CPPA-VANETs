# Progress

Update this file at the end of every work session: what was done, what is next, what is blocked. Phase numbers refer to `Implementation_Plan.md`; deliverable numbers to `PROJECT_BRIEF.md`.

## Status overview

| Phase | Area | Status |
|---|---|---|
| 0 | Repo cleanup | ⬜ not started |
| 1 | Audit + corrected scheme (deliverables 1–3) | 🟨 written; **waiting for group review** |
| 2 | C++/OpenSSL implementation + tests (7) | ⬜ not started (Python prototype exists) |
| 3 | Benchmarks (8) | ⬜ not started |
| 4 | Security + performance docs, comparison (4–6) | ⬜ not started |
| 5 | Report (9) | ⬜ not started |
| 6 | Presentation (10) | ⬜ not started |
| 7 | OMNeT++ bonus | ⬜ not started |

Legend: ⬜ not started · 🟨 in progress · ✅ done · ⛔ blocked

## Log

### 2026-12-03 (session 2)
- Saved the brief as `PROJECT_BRIEF.md` with the agreed changes (reference file note, comparison and test-suite deliverables, OpenSSL only, issuance channel, review checkpoint).
- Wrote `docs/audit.md`: v1 verified correct; 14 findings (2 High: TA framing, replay within Δt).
- Wrote `docs/scheme.md`: v2 with registration signature, replay cache, hedged nonce, epoch-bound pseudonyms, verifiable tracing, signed CRL, message sizes, operation counts, compliance matrix.
- Wrote `prototype/scheme_v2.py`: executes every v2 equation; 20/20 checks pass (`python3 -I prototype/scheme_v2.py`).

### 2026-12-03 (session 1)
- Reviewed the repo against the course PDF; checked v1 math numerically.
- Created `Implementation_Plan.md`, `Progress.md`, `Notes.md`.

## Next up
1. **Group reviews `docs/audit.md` and `docs/scheme.md`** (especially: adding the RA, epoch-bound pseudonyms, 8-byte timestamp).
2. Answer the open questions in Notes.md §5.
3. Phase 0 cleanup, then update README to v2.
4. Phase 2: C++/OpenSSL implementation.

## Blocked
- Phase 2 onwards waits for the v2 review (message format must be frozen first).
