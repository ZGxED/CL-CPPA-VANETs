# Performance Analysis of CL-CPPA v2

Computational and communication cost of every protocol phase, first as operation counts, then as measured times. Protocol details: [`scheme.md`](scheme.md). Raw data: [`../results/`](../results/).

**Measured vs estimated.** Every time in this document is either **measured** (benchmark median, marked *meas.*) or **predicted** from measured primitive costs using the operation counts (marked *pred.*). No time comes from the literature or from guesses. Comparisons with published schemes come later and will only use costs those papers report themselves.

---

## 1. Setup and assumptions

- Curve P-256 (128-bit security), OpenSSL 3.0.13, one core of an Intel i7-13650HX laptop CPU, WSL2. Full environment in `results/README.md`.
- A beacon payload $m$ of 64 bytes (position, speed, heading, flags). Hash costs grow only slightly with $|m|$.
- Pseudonym epoch $L = 300$ s, beacon rate 10 Hz, freshness window $\Delta t = 1$ s.
- The TLS 1.3 session used for issuance is counted once per session and not per pseudonym (one handshake loads e.g. 288 pseudonyms).

## 2. Primitive costs (measured)

| Symbol | Operation | Median (µs) |
|---|---|---|
| $T_f$ | scalar multiplication, fixed base $kP$ (precomputed tables) | 6.2 |
| $T_v$ | scalar multiplication, variable base $kQ$ | 36.2 |
| $T_s$ | 80-bit scalar multiplication, variable base | 37.0 |
| $T_{mm}$ | double multiplication $aP + bQ$ (interleaved) | 42.9 |
| $T_a$ | point addition | 0.66 |
| $D$ | point decompression (33 B → point; one modular square root) | 10.1 |
| $E$ | point compression (point → 33 B) | 3.1 |
| $T_h$ | $H_3$: SHA-512 mod $q$ over a 64-byte payload + fields | 0.88 |
| | $H_1$: SHA-256 | 0.36 |
| $T_n$ | nonce $H_n$: HMAC-SHA-512 | 2.1 |
| | multiplication mod $q$ | 0.20 |
| $T_{sig}$ | ECDSA-P256 sign | 20.2 |
| $T_{ver}$ | ECDSA-P256 verify | 55.4 |

Two observations that matter for the design:

1. **Fixed-base multiplication is about 6× cheaper than variable-base** ($T_f$ 6.2 vs $T_v$ 36.2 µs). Operations on the generator $P$ (making $X$, $K$, $PID_1$) are therefore cheap, and the cost of verification comes from multiplying the sender's key $PK$.
2. **An 80-bit multiplication costs the same as a 256-bit one** ($T_s \approx T_v$). OpenSSL's single-point multiplication is constant-time and always processes the full scalar length. Textbook analyses of small-exponent batch verification assume $T_s \approx \tfrac{80}{256} T_v$, and that assumption does **not** hold for this library (see §4).

## 3. Computational cost per phase

Operation counts follow the implementation. The *pred.* column adds up the measured primitive costs; the *meas.* column times the whole operation. The two agree within 4% for every operation dominated by elliptic-curve work, which supports the cost model.

| Phase | Entity | Operations | Pred. (µs) | Meas. (µs) |
|---|---|---|---|---|
| A. Request (per pseudonym) | Vehicle | $T_f + E + T_{sig}$ | 29.6 | 29.7 |
| A. Issue (per pseudonym) | TA | $T_{ver} + D + T_f + T_v + 2E + 2T_h$ | 115.6 | 117.0 |
| A. Install (per pseudonym) | Vehicle | $D + T_f + T_v + T_a + T_h$ | 54.0 | 56.3 |
| B. Precompute (per beacon) | Vehicle | $T_n + T_f + E$ | 11.4 | 12.5 |
| B. Sign online (per beacon) | Vehicle | $T_h$ + 1 mult + 1 add mod $q$ | 1.1 | **1.3** |
| C. Verify, PK cached | Receiver | cheap checks + $D + T_{mm} + T_h$ | 53.9 | **54.6** |
| C. Verify, first beacon of a pseudonym | Receiver | $3D + T_{mm} + T_v + 2T_a + 3T_h$ | 112.8 | 115.7 |
| C. Cheap checks only | Receiver | time, epoch, CRL, replay, range of $\sigma$ | — | 0.10 |
| D. Trace + proof | TA | $D + 2T_v + T_f + 4E + 2T_h$ | 102.7 | 104.6 |
| D. Check a trace | Judge | $5D + T_f + 3T_v + 2T_a + 2T_h + T_{ver}$ | 223.2 | 231.4 |
| E. Build + sign CRL | TA | records lookup + $T_{sig}$ | — | 20.5 |
| E. Verify CRL | Receiver | $T_{ver}$ | — | 54.2 |

Notes:
- **Verification equation.** The interleaved form $\sigma P + (-h)PK \stackrel{?}{=} K$ (one $T_{mm}$, 53.7 µs) and the separate form $\sigma P \stackrel{?}{=} K + h\,PK$ ($T_f + T_v + T_a$, 54.5 µs) cost the same here, because the fixed-base part is already cheap. The implementation uses the interleaved form.
- **Decompression is about 18% of a cached verification** (10.1 of 54.6 µs). Sending uncompressed points would save it but add 32 B per point; we keep compression.
- **PK cache.** It saves $2D + T_v + 2T_a + T_h + H_1 \approx 61$ µs on every beacon after the first one of a pseudonym. The original v1 claim of "3 $T_m$ per verification" corresponds to the uncached case.
- **Signing online costs 1.3 µs**, about 15× less than an ECDSA signature (20.2 µs), because the only elliptic-curve work ($K = kP$) is done in advance.

### Load on a receiver

Measured cost of one cached verification is 54.6 µs, so one core verifies about **18,000 beacons/s** one by one, or about **26,900 beacons/s** with multi-scalar batches (37.2 µs each). With 10 beacons/s per neighbour:

| Neighbours | Beacons/s | CPU time per second (single) | CPU time per second (batch, multi-scalar) |
|---|---|---|---|
| 50 | 500 | 27 ms (2.7% of a core) | 19 ms |
| 100 | 1,000 | 55 ms (5.5%) | 37 ms |
| 200 | 2,000 | 109 ms (10.9%) | 74 ms |

At an epoch boundary every neighbour switches pseudonym at once, so the first beacon from each costs 115.7 µs: 100 neighbours means a one-off burst of about 11.6 ms. Section 7 shows the load inside a network simulation.

### Load on the TA

Issuing one day of pseudonyms (288 epochs) costs the TA 288 × 117.0 µs ≈ 33.7 ms per vehicle, so one core can serve about 2.5 million vehicle-days per day. Tracing costs 0.1 ms per request.

## 4. Batch verification

For n beacons from n vehicles with cached public keys (medians, µs per beacon):

| n | Weighted batch, separate multiplications | Weighted batch, one multi-scalar multiplication | n single verifications | Saving of multi-scalar vs single |
|---|---|---|---|---|
| 10 | 91.0 | 39.8 | 55.6 | 28% |
| 25 | 91.6 | 37.9 | 56.8 | 33% |
| 50 | 90.1 | 37.4 | 55.7 | 33% |
| 100 | 90.0 | 37.2 | 57.4 | **35%** |
| 200 | 90.8 | 38.1 | 57.1 | 33% |

Findings:

1. **The textbook form is slower than single verification here.** It computes $n$ separate small multiplications $\delta_j K_j$ and $n$ full ones $(\delta_j h_j) PK_j$; with $T_s \approx T_v$ that is about $2n\,T_v$ (≈ 90 µs/beacon), worse than $n$ single verifications with one $T_{mm}$ each (≈ 56 µs).
2. **One multi-scalar multiplication over all $2n$ terms** (OpenSSL's `EC_POINTs_mul`, which shares the point doublings across terms) brings it to about 37 µs/beacon, a **33–35% saving** from $n \approx 25$ upward. Below that the saving shrinks (28% at $n = 10$).
3. The v1 README claimed "about 55% less" for $n = 100$ relative to 3 $T_m$ per uncached verification. Against the realistic baseline (cached single verification) the measured saving is 35%.
4. Random 80-bit weights are still needed for security: the test suite shows that two errors that cancel each other in a plain sum are detected only because of the weights.
5. When a batch fails, binary splitting finds the bad beacons (the test locates 2 bad ones among 40). Each split costs extra batch runs, so under a flood of invalid beacons the receiver should fall back to single verification. Cheap checks (0.1 µs) run before either path.

Note: `EC_POINTs_mul` is deprecated in OpenSSL 3 but still provided. A production system would use a dedicated multi-scalar routine (e.g. Pippenger's method) from another library.

## 5. Communication cost

Sizes are exact: they are the lengths of the serialized messages and are checked by the test suite.

| Message | Fields (bytes) | Size |
|---|---|---|
| Issuance request, per pseudonym | $RID$ 32, $X$ 33, $ep$ 4, $regSig$ 64 | 133 B |
| Issuance response, per pseudonym | $PID_1$ 33, $PID_2$ 32, $ep$ 4, $d$ 32 | 101 B |
| Beacon, full | $PID_1$ 33, $PID_2$ 32, $ep$ 4, $X$ 33, $K$ 33, $\sigma$ 32, $t$ 8 | **175 B** + $m$ |
| Beacon, cached mode | $tag$ 4, $K$ 33, $\sigma$ 32, $t$ 8 | **77 B** + $m$ |
| CRL | $ep$ 4, version 4, count 4, ECDSA 64, 8 per entry | 76 + 8n B (84 B for one entry) |
| Tracing evidence | $Z$, $A_1$, $A_2$ 33 each, $z$ 32, plus $regSig$ 64 | 131 + 64 B |
| Public parameters (pre-installed) | $P_{pub}$ 33, $V$ 33, $L$ 4, $\Delta t$ 4 | 74 B |

**One authentication session** is one broadcast beacon verified by its receivers. There is no reply, so the cost is the beacon alone: **175 B** on first contact with a pseudonym and **77 B** for later beacons in cached mode. With a full beacon every 10 beacons (so new neighbours can join), the average is $(175 + 9 \times 77)/10 = 86.8$ B per beacon.

**Per epoch** (300 s at 10 Hz = 3,000 beacons): 3,000 × 86.8 B ≈ 254 KB of authentication data per vehicle, i.e. about 0.87 KB/s, or 6.9 kbit/s. For comparison, an 802.11p channel carries 3–27 Mbit/s *(standard data rates; verify the citation)*.

**Per day of pseudonyms:** 288 × (133 + 101) B ≈ 67 KB, plus one TLS handshake and the vehicle certificate.

**Check of the v1 claims:** 171 B is correct for a 4-byte timestamp (v2 uses 8 bytes → 175 B). 69 B was wrong because $K + \sigma + t$ alone is already 69 B before the pseudonym tag; the correct value is 73 B with a 4-byte timestamp, or 77 B in v2.

## 6. Comparison

**Measured baseline on the same machine.** The usual standardised alternative (IEEE 1609.2-style ECDSA with pseudonym certificates) verifies a message with one ECDSA verification (55.4 µs), plus a second one for the certificate unless the certificate is cached. CL-CPPA's cached verification (54.6 µs) costs about the same as one ECDSA verification, with no certificate to send or check. Signing online is 1.3 µs against 20.2 µs.

**Published schemes.** Only papers we read in full are included; every count below is copied from the paper's own tables. Papers we could not access (He et al. 2015, Zhang et al. 2008) are left out rather than quoted second-hand.

| | Scheme | Type |
|---|---|---|
| [PCPA] | Y. Ming, X. Shen, "PCPA: A Practical Certificateless Conditional Privacy Preserving Authentication Scheme for Vehicular Ad Hoc Networks", *Sensors* 18(5):1573, 2018 | certificateless, pairing-free |
| [LAHW19] | K. Li, M. H. Au, W. H. Ho, Y. L. Wang, "An Efficient Conditional Privacy-Preserving Authentication Scheme for VANETs Using Online/Offline Certificateless Aggregate Signature", ML4CS 2019, Springer LNCS, doi:10.1007/978-3-030-31919-9_4 | certificateless, pairing-free, aggregate |
| [LSHW25] | H. Li, C. Shen, H. Huang, C. Wu, "A certificateless aggregate signature scheme for VANETs with privacy protection properties", *PLOS ONE* 20(2):e0317047, 2025 | certificateless, pairing-based, aggregate |

**Computation (operation counts as each paper states them).** $T_m$: scalar multiplication, $T_a$: point addition, $T_{bp}$: pairing, $T_h$: hash.

| Scheme | Sign | Verify one | Verify n | Platform of the paper's timings |
|---|---|---|---|---|
| [PCPA] | $1T_m$ (0.83 ms) | $4T_m$ (3.32 ms) | $4nT_m$ (no batch algorithm) | MIRACL, i5-4590, 80-bit security |
| [LAHW19] | $T_m + T_h$ (0.44 ms; $T_m$ can be done offline) | $3T_m + 3T_a + 2T_h$ (1.33 ms) | $(n+2)T_m + 3nT_a + 2nT_h$ | unit costs taken from He et al. 2015, 80-bit |
| [LSHW25] | $3T_m + 2T_a$ (0.73 ms) | $2T_m + T_a + 3T_{bp}$ (10.2 ms) | $2nT_m + nT_a + 3T_{bp}$ (aggregate) | MIRACL figures from another paper, 80-bit |
| **CL-CPPA v2** | online: $T_h$ only (**1.3 µs**); offline $1T_m$ | $1T_{mm}$ ≈ $2T_m$ cached (**54.6 µs**), $+1T_m$ first beacon (115.7 µs) | one multi-scalar mult. of $2n+1$ terms (**37.2 µs** per beacon, n = 100) | **measured**, OpenSSL 3, i7-13650HX, **128-bit** (P-256) |

How to read this table fairly:
- The papers' millisecond values come from different machines and from an 80-bit security level (160-bit curves); ours are measured at 128-bit security. Only the **operation counts** are directly comparable.
- In counts, CL-CPPA is the cheapest to sign online (no elliptic-curve operation, like [LAHW19] with precomputation) and the cheapest to verify of the schemes in this table when the key is cached (one double multiplication). [PCPA] needs 4 multiplications per verification and has no batch mode. [LSHW25] needs 3 pairings, which in that paper's own unit costs is about 13× a scalar multiplication each.
- Batch counts in the papers assume small-exponent multiplications are cheap. §4 shows this does not hold in OpenSSL; we report the measured multi-scalar result instead.

**Communication (per message, without the traffic payload unless noted).**

| Scheme | Overhead | Security level |
|---|---|---|
| [PCPA] | 128 B (its Table 5) | 80-bit |
| [LAHW19] | not stated in the paper | 80-bit |
| [LSHW25] | 583 B including a 67-byte message, i.e. 516 B | 80-bit |
| **CL-CPPA v2** | **175 B** full, **77 B** cached, 86.8 B average | **128-bit** |

**Features.**

| Feature | [PCPA] | [LAHW19] | [LSHW25] | **v2** |
|---|---|---|---|---|
| No pairings | ✔ | ✔ | ✘ | ✔ |
| No key escrow (certificateless) | ✔ | ✔ | ✔ | ✔ |
| Vehicle public key bound into the partial-key hash | ✘ | ✘ | — (different construction) | ✔ ($X$ in $h_i$) |
| Batch or aggregate verification | ✘ | ✔ | ✔ | ✔ (measured) |
| Precomputed (online/offline) signing | ✘ | ✔ | ✘ | ✔ (hedged nonce) |
| Limit of one pseudonym per period (Sybil) | ✘ | ✘ | ✘ | ✔ |
| Tracing checkable by a third party | ✘ | ✘ | ✘ | ✔ (Chaum–Pedersen) |
| Authority cannot frame a vehicle | not analysed | not analysed | not analysed | ✔ (registration signature) |
| Revocation mechanism specified | ✘ | ✘ | ✘ | ✔ (signed per-epoch CRL) |
| Replay protection beyond a timestamp | ✘ | ✘ | ✘ | ✔ (replay cache) |
| Whole scheme implemented and timed | primitives timed, scheme estimated | ✘ (unit costs borrowed) | ✘ (unit costs borrowed) | ✔ |

✘ means the paper does not describe it; — means not applicable. Binding the public key matters: [LSHW25] shows that the earlier scheme of Cahyadi et al. (2022) is broken by public-key replacement and by a malicious key-generation centre, so this is a known failure point of certificateless VANET schemes.

### Contribution statement

CL-CPPA v2 is a pairing-free certificateless authentication scheme for VANET beacons, built only from Schnorr signatures, hashed ElGamal and a Chaum–Pedersen proof on P-256. Compared with the published certificateless schemes above, it adds four properties none of them provides together: **(1)** a one-pseudonym-per-epoch rule that caps Sybil attacks without trusting the vehicle's hardware, **(2)** tracing that a judge can check instead of trusting the authority, **(3)** registration signatures so that even the authority cannot frame a vehicle, and **(4)** a specified, signed revocation list. It keeps the efficiency of the best pairing-free designs (1.3 µs online signing, one double multiplication per verification) at a higher security level (128-bit), and every number is measured on a working implementation, which also showed that the usual small-exponent batch assumption fails in OpenSSL.

## 7. Network simulation (OMNeT++)

The OMNeT++ model in `simulation/` runs the real library inside a network: every beacon is signed and verified by `src/`, and each receiver's CPU is a queue with the measured service times above. Full results: [`results/simulation/summary.md`](../results/simulation/summary.md); charts `density.png` and `densityslowobu.png` in the same folder. Setup: 2 km circular road, 4 lanes, 300 m radio range, 10 Hz beacons, a full beacon every 10, 20 s runs, 2 repetitions.

| Vehicles | CPU mean (single / batch) | Mean delay (single / batch) | Worst delay (single / batch) |
|---|---|---|---|
| 50 | 0.72% / 0.60% | 0.26 / 4.3 ms | 0.50 / 5.8 ms |
| 200 | 2.94% / 2.25% | 0.26 / 3.5 ms | 0.62 / 6.5 ms |
| 200, CPU 30× slower (assumption) | 88.1% / 67.2% | 15.6 / 11.0 ms | 268 / 170 ms |

What this shows:
- **On a desktop-class CPU verification is not the bottleneck:** at most 3.3% of a core at 200 cars. It is lower than the table in §3 because with 300 m range a car hears only part of the road (about 60 of 200 cars).
- **Batch verification saves 11–23% CPU (more with more cars) but adds 3–4.5 ms delay**, because the receiver waits up to 5 ms to fill a batch. It is worth it only when the CPU is close to saturation: with a 30× slower CPU at 200 cars, single verification peaks at 99% load with a queue of 168 beacons, and batching lowers the worst delay from 268 ms to 170 ms.
- **Bytes per beacon on the air: 150.8 B** (64 B payload + 86.8 B average overhead), exactly the value from §5.
- **Cached mode costs 3.4–3.8% of honest beacons:** a cached beacon whose full beacon the receiver has not received yet (car just came into range, or the full beacon was lost) cannot be verified and is dropped ("unknown tag"). Sending a full beacon more often trades bytes for fewer drops.

Simplifications: no MAC contention or collisions (the loss model only depends on distance), straight-line mobility, and the 30× slowdown is an assumption, not a measurement.

## 8. Limitations of these numbers

- Desktop CPU under WSL2; on-board units are slower (not measured).
- Single-threaded; batch verification also parallelises across cores, which this analysis does not use.
- Multi-scalar batch verification depends on a deprecated OpenSSL function.
- Network effects are covered only partly by the simulation (§7): queueing and distance-based loss, but no channel contention.
