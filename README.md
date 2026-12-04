# CL-CPPA: a Certificateless, Pairing-Free Authentication Scheme for VANETs

Conditional privacy-preserving authentication for vehicle-to-vehicle safety beacons, on a single elliptic curve (P-256, 128-bit security). Vehicles sign beacons under short-lived pseudonyms. Receivers verify with public values only. Only the Trusted Authority can reveal who is behind a pseudonym, and it must prove that it did so correctly.

Course project for *Introduction to Cryptography* (requirements: [`MainRequirements.md`](MainRequirements.md), original PDF in the repo).

## The scheme in one page

| Phase | Who | What happens |
|---|---|---|
| Setup | TA | master key $s$, public key $P_{pub} = sP$; CRL signing key $V$ |
| A. Issuance | vehicle ↔ TA | vehicle picks $x$, $X = xP$ and signs $(RID, X, ep)$ with its RA-certified long-term key. TA returns pseudonym $PID_1 = rP$, $PID_2 = RID \oplus H_1(rP_{pub}, PID_1, ep)$ and partial key $d = r + H_2(PID_1, PID_2, X, ep)\cdot s$. Full key $sk = x + d$. One pseudonym per vehicle per 5-minute epoch. |
| B. Signing | vehicle | precomputed $(k, K = kP)$; online $h = H_3(m, PID, X, K, t)$, $\sigma = k + h\,sk$ (1.3 µs) |
| C. Verification | any receiver | cheap checks (time, epoch, CRL, replay cache), then $\sigma P = K + h\,PK$ with $PK = X + PID_1 + h_i P_{pub}$ cached per pseudonym (54.6 µs); batch verification 37.2 µs/beacon |
| D. Tracing | TA, judge | $RID = PID_2 \oplus H_1(s\,PID_1, \dots)$ with a Chaum–Pedersen proof that anyone can check |
| E. Revocation | TA | signed per-epoch CRL, 8 bytes per revoked vehicle |

What makes it more than "Schnorr + pseudonyms":
- **Certificateless, no key escrow:** the TA knows $d$ but not $x$, so it cannot sign for a vehicle.
- **No framing:** the TA cannot even create a new pseudonym in a vehicle's name that would survive a dispute, because it needs the vehicle's own registration signature.
- **Verifiable tracing:** a judge checks the TA's tracing result instead of trusting it.
- **Epoch-bound pseudonyms:** at most one valid pseudonym per vehicle at any time, enforced without trusting the vehicle's hardware (Sybil cap), and all vehicles change pseudonym together.
- **Precomputed hedged nonces:** signing needs no elliptic-curve work online, and a broken random generator alone cannot leak the key.

Full specification: [`docs/scheme.md`](docs/scheme.md). Why v1 had to change: [`docs/audit.md`](docs/audit.md).

## Repository

| Path | Content |
|---|---|
| `report/` | final report: `report.md` (source) and `report.docx` |
| `docs/scheme.md` | v2 specification: entities, notation, all phases, message formats, operation counts, requirement mapping |
| `docs/audit.md` | audit of v1: what was verified, 14 findings and their fixes |
| `docs/performance-analysis.md` | computational and communication cost, measured |
| `docs/security-analysis.md` | informal security analysis: attacker model, all 8 requirements, 12 attacks, limitations |
| `src/` | C++17 / OpenSSL 3 implementation (TA, RA, vehicle, verifier, judge) |
| `tests/test_cppa.cpp` | 62 checks: correctness, every requirement, attacks, limitations |
| `benchmarks/` | benchmark program and model check |
| `results/` | measured data and environment |
| `prototype/scheme_v2.py` | small Python executable spec (correctness only, not for timing) |
| `simulation/` | OMNeT++ 6 bonus: vehicles, RSUs, TA and 5 attacker types, all using the real library; results in `results/simulation/` |
| `PROJECT_BRIEF.md`, `Implementation_Plan.md`, `Progress.md`, `Notes.md` | project management |

## Build, test, benchmark

Needs a C++17 compiler, CMake ≥ 3.16 and OpenSSL ≥ 3.0 with headers (`sudo apt install build-essential cmake libssl-dev`).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/test_cppa                                    # expect: 62 checks, 0 failed
./build/bench_cppa results/bench.csv 2000 > results/bench_raw.md
python3 -I benchmarks/analyze.py results/bench.csv   # model vs measurement
python3 -I prototype/scheme_v2.py                    # Python spec: 20 checks
```

The test output labels each line:
- **PASS:** the scheme behaves as specified.
- **DEMO:** an attack that works if a v2 rule is broken, such as nonce reuse leaking the key.
- **LIMITATION:** a known limit that holds by design, such as relaying a fresh beacon or linkability within one epoch.

## Measured results (i7-13650HX, OpenSSL 3.0.13, one core)

| Operation | Median |
|---|---|
| Sign online / precompute | 1.3 µs / 12.5 µs |
| Verify, key cached / first beacon of a pseudonym | 54.6 µs / 115.7 µs |
| Batch verify (multi-scalar, n = 100), per beacon | 37.2 µs (−35%) |
| ECDSA-P256 sign / verify (baseline) | 20.2 µs / 55.4 µs |
| Beacon overhead, full / cached mode | 175 B / 77 B |

Details and caveats: [`results/README.md`](results/README.md), [`docs/performance-analysis.md`](docs/performance-analysis.md).

## Status

See [`Progress.md`](Progress.md). Done: audit, v2 specification, implementation, tests, benchmarks, performance analysis, security analysis, OMNeT++ simulation. Next: comparison with published schemes, report, presentation.

## License

MIT, see [`LICENSE`](LICENSE).
