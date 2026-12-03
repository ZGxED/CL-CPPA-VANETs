## Environment

- CPU: 13th Gen Intel(R) Core(TM) i7-13650HX
- Library: OpenSSL 3.0.13 30 Jan 2024
- Compiler: g++ 13.3.0, flags: Release (-O3 via CMake default)
- Curve: P-256 (secp256r1); single thread; 2000 iterations per single op

## Results (microseconds per operation; batch rows are per whole batch)

| Group | Operation | n | median | mean | p5 | p95 | iters |
|---|---|---|---|---|---|---|---|
| primitive | Tm  scalar mult, fixed base (k*P) | 1 | 6.23 | 6.48 | 6.12 | 6.95 | 2000 |
| primitive | Tm  scalar mult, variable base (k*Q) | 1 | 36.18 | 37.62 | 35.95 | 42.78 | 2000 |
| primitive | Ts  80-bit scalar mult, variable base | 1 | 36.97 | 39.15 | 36.05 | 49.59 | 2000 |
| primitive | Tmm double mult a*P + b*Q (interleaved) | 1 | 42.90 | 45.21 | 41.95 | 53.76 | 2000 |
| primitive | Ta  point addition | 1 | 0.66 | 0.70 | 0.63 | 0.83 | 2000 |
| primitive | point decompression (33 B -> point) | 1 | 10.10 | 10.74 | 9.80 | 14.20 | 2000 |
| primitive | point compression (point -> 33 B) | 1 | 3.13 | 3.25 | 3.04 | 3.46 | 2000 |
| primitive | mod-q multiplication | 1 | 0.20 | 0.21 | 0.18 | 0.24 | 2000 |
| primitive | Th  H3 (SHA-512 mod q, 64-B payload) | 1 | 0.88 | 0.92 | 0.87 | 1.07 | 2000 |
| primitive | Th  H1 (SHA-256) | 1 | 0.36 | 0.44 | 0.36 | 0.65 | 2000 |
| primitive | Hn  nonce (HMAC-SHA-512) | 1 | 2.06 | 2.50 | 1.95 | 3.67 | 2000 |
| primitive | ECDSA-P256 sign (OpenSSL) | 1 | 20.19 | 21.35 | 19.24 | 25.29 | 2000 |
| primitive | ECDSA-P256 verify (OpenSSL) | 1 | 55.42 | 58.94 | 53.65 | 71.47 | 2000 |
| issuance | vehicle: make request (x, X, regSig) | 1 | 29.67 | 30.94 | 29.20 | 35.65 | 500 |
| issuance | TA: issue pseudonym (verify regSig, PID, d) | 1 | 117.02 | 122.26 | 115.79 | 139.58 | 500 |
| issuance | vehicle: install (check dP, sk = x + d) | 1 | 56.30 | 59.48 | 54.41 | 71.97 | 500 |
| signing | offline: precompute one (k, K) | 1 | 12.54 | 13.62 | 11.90 | 17.26 | 2000 |
| signing | online: sign beacon (H3 + 1 mod mult) | 1 | 1.32 | 1.40 | 1.27 | 2.12 | 2000 |
| verification | verify, first beacon of a pseudonym (no PK cache) | 1 | 115.70 | 121.59 | 112.16 | 149.26 | 2000 |
| verification | verify, cached PK (full Phase C) | 1 | 54.64 | 58.01 | 54.06 | 69.59 | 2000 |
| verification | equation only, separate (sigma*P, h*PK) | 1 | 54.53 | 56.38 | 53.96 | 62.24 | 2000 |
| verification | equation only, combined (one double mult) | 1 | 53.73 | 55.80 | 53.34 | 62.50 | 2000 |
| verification | cheap checks only (time, epoch, CRL, replay, sigma range) | 1 | 0.10 | 0.10 | 0.10 | 0.12 | 2000 |
| verification | parse cached-mode wire beacon (77 B + m) | 1 | 0.02 | 0.02 | 0.02 | 0.02 | 2000 |
| batch | batch verify, n separate mults | 10 | 909.77 | 942.78 | 875.96 | 1168.74 | 400 |
| batch | batch verify, multi-scalar (EC_POINTs_mul) | 10 | 398.27 | 409.61 | 389.89 | 476.61 | 400 |
| batch | n single verifications (cached PK) | 10 | 556.36 | 573.37 | 542.74 | 651.47 | 400 |
| batch | batch verify, n separate mults | 25 | 2290.96 | 2328.43 | 2203.24 | 2612.33 | 160 |
| batch | batch verify, multi-scalar (EC_POINTs_mul) | 25 | 946.61 | 981.76 | 932.29 | 1144.98 | 160 |
| batch | n single verifications (cached PK) | 25 | 1418.86 | 1468.20 | 1367.74 | 1774.24 | 160 |
| batch | batch verify, n separate mults | 50 | 4502.59 | 4589.31 | 4390.53 | 5051.65 | 80 |
| batch | batch verify, multi-scalar (EC_POINTs_mul) | 50 | 1868.02 | 1885.43 | 1848.20 | 1996.83 | 80 |
| batch | n single verifications (cached PK) | 50 | 2786.82 | 2812.50 | 2739.35 | 2979.99 | 80 |
| batch | batch verify, n separate mults | 100 | 9004.59 | 9010.90 | 8800.20 | 9366.21 | 40 |
| batch | batch verify, multi-scalar (EC_POINTs_mul) | 100 | 3715.48 | 3796.31 | 3673.27 | 4264.83 | 40 |
| batch | n single verifications (cached PK) | 100 | 5736.27 | 5858.74 | 5505.62 | 6604.10 | 40 |
| batch | batch verify, n separate mults | 200 | 18157.33 | 18241.53 | 17639.63 | 20064.16 | 20 |
| batch | batch verify, multi-scalar (EC_POINTs_mul) | 200 | 7626.07 | 7729.30 | 7371.73 | 8471.78 | 20 |
| batch | n single verifications (cached PK) | 200 | 11429.77 | 11484.89 | 11029.85 | 12264.09 | 20 |
| tracing | TA: trace + DLEQ proof | 1 | 104.57 | 107.46 | 103.83 | 116.80 | 500 |
| tracing | judge: verify DLEQ + RID + regSig | 1 | 231.42 | 239.03 | 224.47 | 272.96 | 500 |
| revocation | TA: build + sign CRL (1 revoked vehicle) | 1 | 20.47 | 20.88 | 19.41 | 22.91 | 500 |
| revocation | receiver: verify CRL signature (ECDSA) | 1 | 54.18 | 55.64 | 53.69 | 60.97 | 500 |
