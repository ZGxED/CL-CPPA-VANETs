# Results

Measured with `benchmarks/bench_cppa.cpp`. How to reproduce: [`../benchmarks/README.md`](../benchmarks/README.md).

| File | Content |
|---|---|
| `bench_raw.md` | environment + full table (median, mean, p5, p95) |
| `bench.csv` | the same data as CSV |
| `model_check.md` | operation-count model vs measurement; batch cost per beacon |

## Environment (run of 2026-12-03)

| Item | Value |
|---|---|
| CPU | 13th Gen Intel Core i7-13650HX (laptop), one core used |
| OS | Ubuntu 24.04 under WSL2 (kernel 6.18.58.1-microsoft-standard-WSL2), 8 GB RAM |
| Library | OpenSSL 3.0.13 (Ubuntu package) |
| Compiler | g++ 13.3.0, CMake Release (`-O3 -DNDEBUG`) |
| Curve | P-256 / secp256r1 |

These are **desktop-class numbers**. A real on-board unit has a slower embedded CPU, so the absolute times there will be higher (not measured). The ratios between operations are what carries over.

## Headline numbers (medians)

| Operation | Time |
|---|---|
| Sign a beacon, online | **1.3 µs** |
| Precompute one nonce, offline | 12.5 µs |
| Verify a beacon, public key cached | **54.6 µs** |
| Verify the first beacon of a pseudonym | 115.7 µs |
| Batch verify, multi-scalar, n = 100 | **37.2 µs per beacon** (35% less than single) |
| Batch verify, separate multiplications, n = 100 | 90.0 µs per beacon (**slower** than single) |
| Pseudonym issuance: vehicle request / TA / vehicle install | 29.7 / 117.0 / 56.3 µs |
| Tracing with proof (TA) / checking it (judge) | 104.6 / 231.4 µs |
| Baseline ECDSA-P256 sign / verify, same machine | 20.2 / 55.4 µs |

Interpretation: [`../docs/performance-analysis.md`](../docs/performance-analysis.md).
