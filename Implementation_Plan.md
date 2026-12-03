# Implementation Plan: CL-CPPA for VANETs

This is the full plan for taking the project from "scheme sketch in a README" to a gradeable submission: report, presentation, working code with real benchmarks, and the OMNeT++ bonus.

- **PROJECT_BRIEF.md**: the requirements and rules for this work (what "done" means).
- **Progress.md**: what has been done and what is next (update after every work session).
- **Notes.md**: review findings, design decisions, open questions, references to verify.

How the brief's deliverables map to the phases here:

| Brief deliverable | Phase |
|---|---|
| 1 Audit, 2 Corrected scheme | 1 (`docs/audit.md`, `docs/scheme.md`) |
| 3 Compliance matrix | 1 (draft in scheme.md §8), finalized in 4 |
| 4 Security analysis | 4 |
| 5 Performance analysis, 6 Comparison | 3 + 4 |
| 7 Test suite, 8 Benchmarks | 2 + 3 |
| 9 Report | 5 |
| 10 Presentation | 6 |

Grading weights (from the course PDF): Documentation 40%, Presentation 30%, Idea/originality 30%. OMNeT++ is a bonus. Every phase below is tagged with the criterion it serves.

---

## Phase 0: Repo cleanup (Documentation)

- [x] Delete committed Windows artifacts: `*:Zone.Identifier` (two files).
- [x] Keep `MainRequirements.md` + the PDF as the source of truth; delete or rename `requirementsProject.md` to `requirements_old.md` (it is the outdated list).
- [x] Add `.gitignore` (build dirs, `__pycache__`, OMNeT++ `out/`, `results/*.csv` raw dumps if large, `*:Zone.Identifier`).
- [x] Fix the README's broken formatting (nav links, code blocks of the protocol phases, missing sequence diagram). README becomes a short overview that links into `docs/`.

## Phase 1: Fix the scheme (Idea + Documentation)

Audit in `docs/audit.md` (findings F1–F14), corrected scheme v2 in `docs/scheme.md`, every equation executed in `prototype/scheme_v2.py`.

- [x] Audit v1 (brief Phase 1): 14 findings, 2 High, 6 Medium.
- [x] **Nonce (F3):** hedged counter nonce `k = HMAC-SHA512(sk, ctr‖ρ) mod q`, precomputed pool.
- [x] **Replay (F2):** receiver cache of `(PID1, K)` for Δt.
- [x] **Malicious-TA framing (F1):** `regSig` by an RA-certified long-term key; TA stores it.
- [x] **TA nonce r (F4):** CSPRNG/HSM, never reused (demo shows reuse leaks `s`).
- [x] **Epoch-bound pseudonyms (F5, F6):** global epoch `ep`, one pseudonym per (RID, ep) → Sybil cap without trusting the TPD.
- [x] **Verifiable tracing (F7):** Chaum–Pedersen proof for `Z = s·PID1`.
- [x] **Revocation (F8):** signed per-epoch CRL with 8-byte entries.
- [x] **Hashes/encoding/validation (F9, F10)**, **issuance channel (F11)**.
- [x] **PK caching**, corrected sizes 175 B / 77 B (F12).
- [x] Compliance matrix draft (scheme.md §8).
- [x] **Group review of v2** (checkpoint in the brief) → then freeze the message format.
- [x] Update README to v2 (after review).

## Phase 2: Reference implementation (Documentation: "actual calculations")

**Language decision:** C++17 + OpenSSL 3 (`EC_POINT`/`BIGNUM`) as the core library. Reason: real timings, and the same code drops into the OMNeT++ `SecurityLayer` for the bonus. (Alternative considered in Notes.md §3.)

Layout:

```
src/      cppa.hpp / cppa.cpp: params, TA, Vehicle, Verifier, encode/decode
tests/    test_cppa.cpp: correctness + negative tests
bench/    bench_cppa.cpp: timings of primitives and protocol operations
CMakeLists.txt
```

- [x] `Setup()`: P-256 group, master key `s`, `Ppub`.
- [x] `TA::Issue(RID, X, regSig)` → `(PID1, PID2, T_exp, d)`; check `regSig`.
- [x] `Vehicle`: key-gen `x`, partial-key check `dP == PID1 + h_i·Ppub`, `sk = x + d`, pseudonym pool, nonce counter, precomputed `K` pool.
- [x] `Vehicle::Sign(m, t)` → message struct; serialize to exact bytes.
- [x] `Verifier::Verify(M)`: cheap checks first (time, expiry, CRL, replay cache), then EC equation; PK cache.
- [x] `Verifier::BatchVerify(Ms)`: 80-bit random weights; on failure, binary-split to find the bad ones.
- [x] `TA::Trace(PID1, PID2, T_exp)` → RID; `TA::Revoke(RID)` → CRL entries.
- [x] **Tests:** happy path; tampered m / t / K / σ / X / PID; expired pseudonym; revoked pseudonym; replay inside Δt; key replacement (swap X) fails; batch with 1 bad among n is detected and located; trace returns the right RID and its DLEQ proof checks. (The Python prototype already has these checks; port them to C++.)

## Phase 3: Benchmarks (Documentation: performance)

- [x] Microbenchmarks (≥1000 runs, median + stddev): Tm (scalar mult), Ts (80-bit mult), point add, SHA-256, multi-scalar 2-term, ECDSA-P256 sign/verify (as a baseline).
- [x] Protocol ops: issue, sign (online vs offline part), verify (with/without PK cache), batch verify for n = 10, 50, 100, 200.
- [x] Record machine (CPU, OS, OpenSSL version) into `results/`.
- [x] Script that turns CSV into the tables and two plots (verify time vs n: single vs batch; comparison vs other schemes).

## Phase 4: Analysis documents (Documentation)

- [x] `docs/security-analysis.md`
  - Attacker model: outside attacker (Dolev–Yao on the radio channel), inside malicious vehicle, colluding vehicles, honest-but-curious RSU, malicious TA (Type II), Type I key-replacement adversary.
  - Assumptions: ECDLP/CDH on P-256, ROM, TPD integrity, loose time sync, secure issuance channel.
  - One subsection per official requirement (all 8): mechanism → why it holds → what breaks it.
  - Extra attacks: Sybil, DoS by bogus signatures, collusion, nonce reuse, malicious TA.
  - **Limitations** section (honest): no formal proof, TA is fully trusted for privacy, within-pseudonym linkability, location tracking, CRL growth, TPD assumption.
- [x] `docs/performance-analysis.md` (measured; comparison with published schemes still open)
  - Op-count table per entity (TA / vehicle / verifier) using Tm, Ts, Th.
  - Measured timings from Phase 3.
  - Communication cost: per-field byte table, full vs cached mode, total per authentication session.
  - Comparison table vs 4–5 published schemes (pairing-based IBS, pairing-free IBS, other CL schemes) using the same Tm/Tp unit costs, plus a feature table (verifiable tracing, anti-framing, Sybil cap, batch). Only schemes whose papers we have actually read.
  - Contribution statement (see Notes.md §1).

## Phase 5: Report (Documentation: 40%)

`report/` (Markdown → PDF with pandoc, or LaTeX if the course prefers). Sections exactly as the PDF lists:

1. Introduction and application scenario
2. Problem statement and motivation (why PKI certificates / pairing-based / ID-based schemes are not enough: cost, key escrow, key replacement)
3. System model and entities
4. Security and privacy requirements (the official 8)
5. Proposed scheme and protocol steps
6. Cryptographic primitives and math (P-256, Schnorr, CL keys, batch verification math, correctness proofs)
7. Informal security analysis
8. Computational cost
9. Communication cost
10. Conclusion and future work (formal proof, group-signature alternative, mix zones, post-quantum)
11. References (only ones checked by hand, see Notes.md §6)

- [ ] **Contribution statement** (one paragraph, also on a slide): what this scheme fixes or improves vs prior work.

## Phase 6: Presentation (30%)

- [ ] ~12–15 slides: scenario → problem → model → scheme (one slide per phase) → requirement mapping → attacks → costs + comparison chart → demo → limitations → conclusion.
- [ ] Live or recorded demo: run tests/bench, show a tampered message rejected and a trace.
- [ ] Split slides across all group members; each member must be able to explain the verify equation and one attack.

## Phase 7: OMNeT++ bonus

Done in plain OMNeT++ 6.5 (no INET/Veins/SUMO, to keep setup risk low). See `simulation/README.md`.

- [x] Modules `Authority` (RA + TA), `Rsu`, `Vehicle`, `Medium`; every signature, verification, trace, judge check and CRL uses the Phase 2 library; CPU cost from the measured medians.
- [x] Scenarios: Demo (GUI), Attacks (5 attacker types), Density 20–200 cars single vs batch, DensitySlowObu (30× slower CPU, assumption).
- [x] Metrics: verifier decision per beacon kind, CPU load, end-to-end delay, queue length, bytes/beacon, CRL latency.
- [x] Results and charts in `results/simulation/`; cited in security-analysis.md and performance-analysis.md §7.
- [ ] Not done: ECDSA baseline run, MAC contention (Veins), SUMO mobility. One report subsection and one slide still to write.

---

## Order and dependencies

```
Phase 0 ─► Phase 1 ─► Phase 2 ─► Phase 3 ─┬─► Phase 4 ─► Phase 5 ─► Phase 6
                                          └─► Phase 7 (bonus, parallel)
```

Phase 1 must be done before code (it changes the nonce and message format). Phase 4 can start in parallel with Phase 2 for everything except the measured numbers.

## Definition of done

- All 8 official requirements have a row in the mapping table and a subsection in the security analysis.
- Every number in the report comes from a benchmark or a shown calculation.
- Every reference was opened and checked.
- Tests pass, benchmarks reproducible with one command.
- Each group member can present any part.
