# Notes

Working notes: design decisions and their reasons, open questions, things to verify. The plan is in `Implementation_Plan.md`, status in `Progress.md`, the brief in `PROJECT_BRIEF.md`. The full audit is in `docs/audit.md` and the corrected scheme in `docs/scheme.md`.

---

## 1. Is the idea good for the course requirements?

**Yes, as long as the contribution is stated clearly.**

Good:
- VANETs are explicitly in the course's list of scenarios, and conditional privacy-preserving authentication (CPPA) is exactly the problem the 8 requirements describe.
- One coherent mechanism covers all 8 requirements, instead of glued-together primitives (the PDF says gluing is not enough).
- Pairing-free + certificateless is a defensible choice: cheaper than pairings, no certificate management, no key escrow of existing keys.

Risk: **originality (30%)**. Pairing-free certificateless CPPA for VANETs is a crowded research area, and other groups may pick VANETs too.

**Candidate contributions of v2** (the claims must be checked against the literature before we call any of them new; see §6):
1. **X bound into the partial key**, which blocks public-key replacement (a known technique, but justify it and show the attack it prevents).
2. **Anti-framing registration signature** through a separate RA: the TA cannot create a pseudonym in a vehicle's name.
3. **Epoch-bound pseudonyms**: one valid pseudonym per vehicle at any time, enforced by TA policy plus verification, not by the TPD. This gives a Sybil cap and a synchronised pseudonym change.
4. **Verifiable tracing**: a Chaum–Pedersen proof lets a judge check the TA's tracing result, giving a full evidence chain.
5. **Hedged precomputed nonces**: signing needs no EC operation online, and a weak RNG or a rolled-back counter alone cannot leak the key.
6. Engineering: a cached PK (2 Tm verify), batch verification with bad-signature search, a replay cache, cheap checks ordered before EC operations.

Items 2–4 are the strongest "our design" story.

## 2. Audit status (2026-12-03)

- v1 is mathematically correct (algebra + prototype).
- 14 findings (F1–F14): 2 High (TA framing, replay within Δt), 6 Medium, 3 Low, 3 Doc. All fixed in v2 without changing the core.
- `prototype/scheme_v2.py`: 20/20 checks pass, including two attack demos (a reused signing nonce leaks sk; a TA reusing r leaks s). Correctness only, not for timing.

## 3. Design decisions

| Decision | Choice | Why | Alternatives |
|---|---|---|---|
| Curve | NIST P-256 | 128-bit security, in OpenSSL, used in IEEE 1609.2 | secp256k1; Curve25519 (cofactor 8 complicates the math) |
| Hash | SHA-256 for masks and tags, SHA-512 mod q for scalars, domain tags | unambiguous; negligible reduction bias | SHA-3 |
| Signature core | Schnorr | linear → batch verification; simple argument | ECDSA (no clean batching) |
| Nonce | HMAC-SHA-512(sk, ctr‖ρ) | precomputable; survives RNG failure or counter rollback alone | RFC 6979 (message-dependent, so no precomputation) |
| Pseudonym validity | global epoch, L = 300 s (proposed) | Sybil cap, no fingerprint, synchronous change | per-vehicle T_exp (v1) |
| Timestamp | 8 bytes (64-bit µs) | IEEE 1609.2 uses a 64-bit time *(verify)*; µs resolution | 4 bytes → 171/73 B beacons |
| Anti-framing | regSig under an RA-certified key | TA alone cannot frame | none without a second authority |
| Tracing proof | Chaum–Pedersen DLEQ | standard, cheap (3 Tm prove, 4 Tm verify) | trust the TA |
| Issuance channel | TLS 1.3 or service point, bulk | standard; the response is self-checking anyway | ECIES per pseudonym |
| Implementation | C++17 + OpenSSL 3 (benchmarks), Python prototype (correctness) | real timings; same code for OMNeT++ | Python only (timings meaningless) |
| Batch weights | 80-bit δ | standard small-exponent test | 128-bit |

## 4. Sizes

See `docs/scheme.md` §5: full beacon 175 B, cached 77 B (4-byte tag), average 86.8 B with a full beacon every 10. Issuance 133 B request / 101 B response per pseudonym. CRL 76 + 8n B. Tracing evidence 131 B.

## 5. Open questions

- [x] **Team of 2, deadline in 2 days (from 2026-12-03).** Presenters know the course material up to ZKPs; the study guide (`docs/study-guide.md`) builds the scheme from Schnorr/ZKP + Diffie–Hellman.
- [ ] Report format: PDF from Markdown, Word or LaTeX?
- [x] OMNeT++ bonus: first dropped, then done after all in plain OMNeT++ 6.5 without Veins/SUMO (2026-12-03, session 5). Results in `results/simulation/`.
- [x] v2 accepted (2026-12-03) with defaults: RA entity, L = 300 s, Δt = 1 s, 8-byte timestamp, 288 pseudonyms/day.
- [ ] Do other groups also do VANETs?

## 6. References

### Checked (full text read, 2026-12-04)
- Y. Ming, X. Shen, "PCPA: A Practical Certificateless Conditional Privacy Preserving Authentication Scheme for Vehicular Ad Hoc Networks", Sensors 18(5):1573, 2018, doi:10.3390/s18051573. Note: its text says 195 B but its own sum and Table 5 give 128 B.
- K. Li, M. H. Au, W. H. Ho, Y. L. Wang, "An Efficient Conditional Privacy-Preserving Authentication Scheme for Vehicular Ad Hoc Networks Using Online/Offline Certificateless Aggregate Signature", ML4CS 2019, Springer LNCS, doi:10.1007/978-3-030-31919-9_4 (accepted manuscript from the PolyU repository).
- H. Li, C. Shen, H. Huang, C. Wu, "A certificateless aggregate signature scheme for VANETs with privacy protection properties", PLOS ONE 20(2):e0317047, 2025, doi:10.1371/journal.pone.0317047. Shows Cahyadi et al. 2022 is broken by public-key replacement and a malicious KGC.

### Metadata checked, full text NOT read (cite only for what the abstract says)
- D. He, S. Zeadally, B. Xu, X. Huang, IEEE TIFS 10(12):2681–2691, 2015, doi:10.1109/TIFS.2015.2473820 (abstract: pairing-free identity-based CPPA).
- C. Zhang, R. Lu, X. Lin, P.-H. Ho, X. Shen, IEEE INFOCOM 2008, pp. 246–250 (identity-based batch verification; pages as cited in Li et al. 2019).
- E. F. Cahyadi et al., Int. J. Distributed Sensor Networks 18(5), 2022 (as cited by Li et al. 2025; not opened).

### Still to verify (do NOT cite before opening each one)

Listed from memory; titles, years and venues must be checked against the real paper.

- Al-Riyami & Paterson, "Certificateless Public Key Cryptography", ASIACRYPT 2003. (CL foundation; check the "binding technique" and trust-level-3 claim used in audit.md)
- Girault, "Self-Certified Public Keys", EUROCRYPT 1991. (trust levels)
- Schnorr, "Efficient Signature Generation by Smart Cards", J. Cryptology 1991.
- Pointcheval & Stern, "Security Arguments for Digital Signatures and Blind Signatures", J. Cryptology 2000. (forking lemma)
- Chaum & Pedersen, "Wallet Databases with Observers", CRYPTO 1992. (DLEQ proof)
- Bellare, Garay & Rabin, "Fast Batch Verification for Modular Exponentiation and Digital Signatures", EUROCRYPT 1998.
- Raya & Hubaux, "Securing Vehicular Ad Hoc Networks", J. Computer Security 2007.
- Lin, Sun, Ho & Shen, "GSIS", IEEE TVT 2007.
- Zhang, Lu, Lin, Ho & Shen, "An Efficient Identity-Based Batch Verification Scheme for Vehicular Sensor Networks", IEEE INFOCOM 2008.
- He, Zeadally, Xu & Huang, "An Efficient Identity-Based CPPA Scheme for VANETs", IEEE TIFS 2015.
- RFC 6979; IEEE 1609.2; NIST SP 800-186 / SEC 2.
- Nonce-bias attacks (hidden number problem): Howgrave-Graham & Smart 2001 or Nguyen & Shparlinski 2002/2003.
- [x] Recent certificateless CPPA papers for the comparison: PCPA 2018, Li et al. 2019, Li et al. 2025 (above).
- TODO: search whether epoch-bound one-per-epoch pseudonyms and DLEQ-verifiable tracing already appear in VANET CPPA papers; adjust the contribution claims accordingly.

## 7. Measurement findings (2026-12-03)

- OpenSSL 3.0 P-256: fixed-base mult 6.2 µs vs variable-base 36.2 µs; an 80-bit mult costs the same as a full one (constant-time ladder). So the small-exponent batch test only pays off as one multi-scalar multiplication (`EC_POINTs_mul`, deprecated): −35% at n = 100. The textbook form is about 60% *slower* than single verification. Good material for the report: an assumption from the literature that fails on a real library.
- Cached verify (54.6 µs) ≈ ECDSA verify (55.4 µs); online sign 1.3 µs vs ECDSA sign 20.2 µs.
- Point decompression is 18% of verification cost.
- Operation-count model predicts measured times within 4% for all EC-dominated operations.

## 8. Scratch

- Batch failure search: binary splitting costs about 2·b·log₂(n) extra batches for b bad signatures.
- Multi-scalar multiplication (Straus/Pippenger) would make batch verify much cheaper than (n+1) Tm; OpenSSL 3 still has `EC_POINTs_mul` (deprecated). Worth measuring.
- At an epoch boundary there is a Δt grace, so a vehicle can briefly have 2 valid pseudonyms. Acceptable; mention it.
- The epoch scheme means all vehicles change pseudonym together: good for unlinkability, but caches for all neighbours are flushed at once (a burst of full beacons and 3 Tm verifications right after the boundary). Measure in OMNeT++.
