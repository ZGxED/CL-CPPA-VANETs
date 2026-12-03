| Operation | Model | Predicted (µs) | Measured (µs) | Diff |
|---|---|---|---|---|
| vehicle: make request (x, X, regSig) | Tf + E + T_sig | 29.6 | 29.7 | +0% |
| TA: issue pseudonym (verify regSig, PID, d) | T_ver + D + Tf + Tv + 2E + 2Th | 115.6 | 117.0 | +1% |
| vehicle: install (check dP, sk = x + d) | D + Tf + Tv + Ta + Th | 54.0 | 56.3 | +4% |
| offline: precompute one (k, K) | Hn + Tf + E | 11.4 | 12.5 | +10% |
| online: sign beacon (H3 + 1 mod mult) | Th + mod mult | 1.1 | 1.3 | +23% |
| verify, cached PK (full Phase C) | D + Tmm + Th | 53.9 | 54.6 | +1% |
| verify, first beacon of a pseudonym (no PK cache) | 3D + Tmm + Tv + 2Ta + 3Th | 112.8 | 115.7 | +3% |
| TA: trace + DLEQ proof | D + 2Tv + Tf + 4E + 2Th | 102.7 | 104.6 | +2% |
| judge: verify DLEQ + RID + regSig | 5D + Tf + 3Tv + 2Ta + 2Th + T_ver | 223.2 | 231.4 | +4% |

| n | Weighted batch, separate mults (µs/beacon) | Batch, multi-scalar (µs/beacon) | Single, cached PK (µs/beacon) | Multi-scalar saving |
|---|---|---|---|---|
| 10 | 91.0 | 39.8 | 55.6 | 28% |
| 25 | 91.6 | 37.9 | 56.8 | 33% |
| 50 | 90.1 | 37.4 | 55.7 | 33% |
| 100 | 90.0 | 37.2 | 57.4 | 35% |
| 200 | 90.8 | 38.1 | 57.1 | 33% |
