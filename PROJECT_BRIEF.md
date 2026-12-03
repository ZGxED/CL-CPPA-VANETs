# CL-CPPA Project: Technical Review and Completion Brief

The working brief for the project. `Implementation_Plan.md` turns it into tasks, `Progress.md` tracks them, `Notes.md` holds decisions and open questions.

## Context

Project: **CL-CPPA: A Certificateless, Pairing-Free Authentication Scheme for VANETs**

Reference files:
1. `README.md`: the v1 scheme. (The original `CL-CPPA_ ECC Authentication Scheme for VANETs.md` is not in the repo, only its `:Zone.Identifier` leftover. Add it if it holds content the README lost, such as the sequence diagram.)
2. `Introduction_to_Cryptography_Project_Description.pdf` (text copy: `MainRequirements.md`): the official requirements.

**Do not replace the project with a different proposal.** Keep the core idea unless a fundamental cryptographic flaw forces a change.

## Phase 1: Cryptographic design audit

Review before writing anything else:
- Correctness of all equations: key generation and derivation, pseudonym issuance, partial key generation and check, signing, verification, batch verification, tracing, revocation.
- Hash usage and domain separation; deterministic nonce generation; ECC operations and assumptions.
- Specifically: are signing and verification consistent? Is the scheme really certificateless? Can the TA impersonate vehicles or recover their full private keys? Are the security claims justified?

For each flaw: explain it, its security impact, a justified correction, and update every dependent equation and step. Do not assume the design is secure because the documentation says so.

**Checkpoint: stop after the audit and the corrected scheme for the group's review; everything later depends on those equations.**

## Phase 2: Security and privacy requirements

Address all eight official requirements: (1) message authentication, (2) privacy preservation, (3) traceability, (4) identity anonymity, (5) unlinkability, (6) impersonation resistance, (7) modification resistance, (8) replay resistance.

For each: the responsible mechanism, how it works, its assumptions, its limitations. Never claim full protection for partial protection.

## Phase 3: Informal security analysis

**A. Attacker model**, with distinct capabilities: external attackers, malicious vehicles, compromised or malicious RSUs, malicious or compromised TA, colluding vehicles, passive eavesdroppers, active modification and replay attackers.

**B. Assumptions:** ECDLP, CDH where used, random oracle model, hash security, TA assumptions, TPD assumptions.

**C. Attacks:** signature forgery, vehicle impersonation, replay, message modification, man-in-the-middle, identity disclosure, pseudonym linkability, malicious TA / key escrow, collusion, nonce leakage and reuse, Sybil, denial of service. For each: scenario, attacker's goal, relevant mechanisms, why it succeeds or fails under the assumptions, what remains.

**D. Limitations:** stated explicitly.

Do not present an informal argument as a proof. Use game-based definitions with Type I / Type II adversaries where appropriate.

## Phase 4: Performance analysis

**A. Computational cost** per entity (vehicle, TA, RSU): hashes, scalar multiplications, point additions, modular operations, encryption/decryption, signature generation and verification, key generation. For: issuance, signing, single verification, batch verification, tracing, revocation. Give counts, cost expressions, estimated time and all assumptions.

The issuance channel must be defined concretely (e.g. TLS 1.3 or a service point) before its cost can be counted.

**B. Benchmarks** with **OpenSSL** on secp256r1: key generation, signing, verification, batch verification, relevant EC operations. Document hardware and software. Keep measured values separate from estimates. The README's "illustrative" timings must not be presented as results.

**C. Communication cost:** every message (issuance, beacons, public parameters, revocation) with fields, field sizes and totals; total overhead of one authentication session; check the README's 171-byte and 69-byte claims.

## Phase 5: Report structure (exactly as the PDF)

1. Introduction and application scenario · 2. Problem statement and motivation · 3. System model and entities · 4. Security and privacy requirements · 5. Proposed scheme and protocol steps · 6. Cryptographic primitives and mathematics · 7. Informal security analysis · 8. Computational cost · 9. Communication cost · 10. Conclusion and future improvements · 11. References.

Consistent notation, step-by-step phases, correctly formatted equations, tables where they help, reasoned claims, real references, no invented results or citations.

## Phase 6: Quality and originality

Grading: documentation 40%, presentation 30%, idea 30%. The PDF also requires a justified design contribution (not just combining algorithms), clear understanding, justified security mechanisms, performance backed by calculations and assumptions, proper references, and that every member understands the whole project.

Assess whether CL-CPPA contributes something beyond combining known algorithms; if not enough, propose realistic improvements that keep its core.

## Deliverables

1. **Technical audit**: errors, weaknesses, inconsistencies.
2. **Corrected scheme**: revised equations and steps.
3. **Requirements compliance matrix**: each official requirement → mechanism → status.
4. **Security analysis**: attacker model and attack-by-attack assessment.
5. **Performance analysis**: computational and communication costs.
6. **Comparison with published schemes**: a table against 4–5 published VANET authentication schemes using the same unit costs, plus a one-paragraph contribution statement.
7. **Test suite**: shows that valid messages are accepted and that tampered fields, replays, swapped keys, expired or revoked pseudonyms and a bad signature inside a batch are all rejected. Doubles as the presentation demo.
8. **Benchmark code**: working, with reproducible instructions.
9. **Final report** following the official structure.
10. **Presentation**: slides with speaker notes, split across all group members.

## Rules

- Work incrementally; audit before expanding documentation.
- Never invent proofs, benchmarks, results or references.
- Separate verified properties from assumptions and unproven claims.
- Never silently ignore a cryptographic flaw.
- Keep the original objectives where technically possible; explain and justify every major change.
- Cryptographic correctness comes before presentation or completeness.

**Goal:** a technically correct, academically defensible scheme and a complete course project that meets the official requirements.
