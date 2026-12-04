# Benchmarks

`bench_cppa.cpp` times every primitive and protocol operation of CL-CPPA v2 on OpenSSL (P-256). `analyze.py` checks the operation-count model against the measurements.

## Reproduce

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
./build/test_cppa                                   # 62 checks must pass first
./build/bench_cppa results/bench.csv 2000 > results/bench_raw.md
python3 -I benchmarks/analyze.py results/bench.csv
```

Requirements: a C++17 compiler, CMake ≥ 3.16, and OpenSSL ≥ 3.0 with headers (`libssl-dev` on Ubuntu).

## Method

- Single thread, wall clock (`std::chrono::steady_clock`). A warm-up runs before every measurement.
- 2000 iterations per single operation. Batches use max(20, 4000/n) repetitions.
- Very fast operations (hashes, point additions, modular multiplications) are timed 10–100 at a time and divided.
- Reported: median, mean, 5th and 95th percentile. **Use the median**: it is robust to OS noise (the machine runs WSL2).
- Inputs are random and precomputed outside the timed region.
- Batch benchmarks use beacons from n distinct vehicles with public keys already cached (steady state).

## What is measured

| Group | Operations |
|---|---|
| primitive | fixed-base and variable-base scalar multiplication, 80-bit multiplication, double multiplication, point addition, point compression and decompression, mod-q multiplication, the scheme's hashes, HMAC nonce, ECDSA sign and verify |
| issuance | vehicle request, TA issue, vehicle install |
| signing | offline nonce precompute, online sign |
| verification | first beacon, cached PK, equation variants, cheap checks, cached-mode parsing |
| batch | n = 10…200: weighted batch with separate multiplications, weighted batch with one multi-scalar multiplication, n single verifications |
| tracing / revocation | TA trace and proof, judge check, CRL sign and verify |

Results and their interpretation: [`../results/README.md`](../results/README.md) and [`../docs/performance-analysis.md`](../docs/performance-analysis.md).
