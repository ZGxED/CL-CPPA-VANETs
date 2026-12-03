# CL-CPPA: a certificateless, pairing-free authentication scheme for VANETs

Conditional privacy-preserving authentication over an elliptic curve (secp256r1, 128-bit security). Vehicles sign beacons under short-lived pseudonyms. Only the Trusted Authority can trace a pseudonym back to a real identity.

[Model](#model)[Protocol](#proto)[Requirements](#map)[Cost](#cost)[Attacks](#attacks)[OMNeT++](#sim)

## 1. System model and notation

### Entities

**TA**: trusted authority, holds master key s, can trace and revoke.

**OBU**: vehicle on-board unit with a tamper-proof device (TPD).

**RSU / peer**: any verifier. It needs only public parameters and the revocation list.

### Primitives

Group G of prime order q, generator P. Hashes H1: G×T→{0,1}²⁵⁶, H2, H3 → Zq* (SHA-256). Security rests on ECDLP/CDH in the random-oracle model.

### Public parameters

params = (G, q, P, Ppub=sP, H1, H2, H3)

Master key s ∈ Zq* never leaves the TA.

## 2. Protocol flow

### Phase A: pseudonym issuance (offline or at an RSU, over a secure channel)

The vehicle with real identity RID picks a fresh secret x ∈ Zq*, computes X = xP and sends (RID, X) to the TA, authenticated by its long-term credential. The TA then does:

1\. pick r ∈ Z_q\* PID1 = r·P 2. PID2 = RID ⊕ H1(r·P_pub ‖ T_exp) // only the TA can recompute r·P_pub = s·PID1 3. h_i = H2(PID1 ‖ PID2 ‖ X ‖ T_exp) 4. d = r + h_i·s mod q // partial private key 5. send (PID = (PID1, PID2, T_exp), d) encrypted to the vehicle

The vehicle checks d·P = PID1 + h_i·Ppub. Its full signing key is sk = x + d mod q. The TA knows d but not x, so it cannot sign for the vehicle. The matching public key is computable by anyone: PK = X + PID1 + h_i·Ppub. No certificate is needed. A vehicle loads many pseudonyms and rotates them.

### Phase B: sign (vehicle)

k = H(sk ‖ m ‖ t) // deterministic nonce, avoids RNG failure K = k·P // precomputable offline h = H3(m ‖ PID ‖ X ‖ K ‖ t) σ = k + h·sk mod q send M = ( m, PID1, PID2, T_exp, X, K, σ, t )

### Phase C: verify (any receiver)

1\. check |now − t| ≤ Δt, now \< T_exp, PID1 ∉ revocation list 2. h_i = H2(PID1‖PID2‖X‖T_exp), h = H3(m‖PID‖X‖K‖t) 3. accept iff σ·P = K + h·( X + PID1 ) + (h·h_i)·P_pub

**Correctness.** σP = kP + h(x+d)P = K + h(X + dP) = K + h(X + PID1 + h_i·Ppub). ✔

**Batch verification** for n messages, with random 80-bit weights δj:

(Σ δ_j σ_j)·P = Σ δ_j K_j + Σ (δ_j h_j)(X_j + PID1_j) + (Σ δ_j h_j h\_{i,j})·P_pub

### Phase D: tracing and revocation (TA only)

RID = PID2 ⊕ H1( s·PID1 ‖ T_exp ) // since s·PID1 = r·P_pub → add RID's pseudonyms (PID1 values) to the CRL, broadcast via RSUs

### Message sequence

## 3. How each requirement is achieved

| Requirement | Mechanism | Why it holds |
| --- | --- | --- |
| Privacy preservation | RID appears only inside PID2, masked by H1(r·Ppub‖T). | Unmasking needs s or r. Otherwise the attacker faces CDH on (P, PID1, Ppub) and the random oracle. |
| Unlinkability | Every pseudonym uses fresh r and x. Every signature uses fresh K. | PID1, X, K are independent uniform points. Nothing constant is transmitted, so two pseudonyms or two signatures cannot be correlated. This covers the cryptographic layer. MAC and IP addresses must rotate with the pseudonym. |
| Message authentication | A valid σ needs sk = x + d. Obtaining d needs the TA. | Forging a signature without sk reduces to ECDLP via the forking lemma. |
| Message integrity | m and t are inside H3. | Any bit flip changes h and breaks the verification equation. |
| Non-repudiation | X is bound to RID by the TA through h_i. x exists only in the vehicle’s TPD. | The vehicle cannot deny its signature. The TA cannot frame it, because it cannot produce σ without x. This is the benefit of the certificateless design. |
| Traceability | RID = PID2 ⊕ H1(s·PID1‖T) | Only the TA holds s. Traceable at any time, with no pairing and no database lookup. |
| Attack resistance | Timestamp, expiry, CRL, deterministic nonce, TPD, batch verification. | See section 5. |

## 4. Cost evaluation

Let Tm be one EC scalar multiplication and Ts a small-exponent multiplication (80-bit). Hash and modular operations are negligible (\< 0.01 ms). The timings below are illustrative values in the range reported for a desktop-class CPU. **Replace them with your own benchmark** (OpenSSL or micro-ecc on your machine).

| Operation | Cost | Time (illustrative) |
| --- | --- | --- |
| Sign | 1 Tm (offline-precomputable) | ≈ 0.45 ms, ≈ 0 online |
| Verify, single | 3 Tm | ≈ 1.35 ms |
| Verify, batch of n | (n+2) Tm + n Ts | n = 100: ≈ 61 ms vs 135 ms (about 55% less) |
| Pairing-based CPPA (typical) | ≈ 3 pairings + extra mults to verify | ≈ 10 to 15 ms single verify |

**Communication overhead per message** (compressed points, 33 B each): PID1 33 + PID2 32 + X 33 + Texp 4 + K 33 + σ 32 + t 4 = 171 bytes on top of m. That fits a standard 802.11p beacon comfortably. Since X and PID stay constant within a pseudonym period, they can be sent only once per period and cached by neighbors. After that the per-beacon overhead falls to 69 bytes (K, σ, t plus a short pseudonym tag).

## 5. Security analysis

### Forgery / impersonation

Producing σ for a chosen PK without sk solves ECDLP (forking lemma, ROM). A forged PID needs d, which is a TA-signed Schnorr-style value.

### Replay

Timestamp window Δt, pseudonym expiry Texp and fresh K. Old messages fail the freshness check.

### Modification / MITM

The hash binds m, PID, X, K, t. Altering any field invalidates σ. Swapping X changes PK and fails.

### Malicious TA / key escrow

The TA knows d but not x. It cannot sign for any vehicle. This is the main gain over plain ID-based schemes.

### Collusion of vehicles

Each d is tied to its own PID1 and X through h_i. Combining several d values does not reveal s (one equation per vehicle, r unknown).

### Nonce leakage

A repeated or biased k leaks sk in any Schnorr scheme. The deterministic k = H(sk‖m‖t) removes that risk.

### Sybil / pseudonym abuse

The TPD limits the number of active pseudonyms and the TA caps issuance per period. Revocation through the CRL.

### DoS by bogus signatures

Cheap checks (time, expiry, CRL) run before any EC operation. Batch verification absorbs bursts, and a failing batch is bisected to find the bad signature.

Honest limits. The security argument here is a reduction sketch in the random-oracle model, not a full formal proof. Your report should add the game-based proof (Type I and Type II adversaries for the certificateless setting). Unlinkability is cryptographic only. Location, speed and timing patterns can still link beacons, and the reduced 69-byte mode helps only if pseudonyms are changed at mix zones.

## 6. OMNeT++ simulation plan (bonus)

### Stack

OMNeT++ 6 + INET + Veins (802.11p) + SUMO for mobility. Use a real crypto library (OpenSSL EC or micro-ecc) inside a `SecurityLayer` module.

### Modules

`TA` (issuance, trace), `RSU` (CRL relay, batch verifier), `Vehicle` (pseudonym pool, signer, verifier queue).

### Method

Benchmark each crypto call once with a real library and feed the measured time into `scheduleAt(simTime() + t_crypto, msg)`. Beacons at 10 Hz, density 20 to 200 vehicles.

### Metrics

End-to-end delay, packet delivery ratio, verification-queue length, message loss versus density, bytes per beacon, single versus batch verification.

void Vehicle::onBeacon(BeaconMsg\* b) { if (!freshAndNotRevoked(b)) { drop(b); return; } queue.push(b); if (queue.size() >= BATCH_N || timerExpired()) scheduleAt(simTime() + tBatchVerify(queue.size()), new cMessage("verifyDone")); }