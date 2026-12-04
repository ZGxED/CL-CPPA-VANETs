---
title: "CL-CPPA: A Certificateless, Pairing-Free Conditional Privacy-Preserving Authentication Scheme for Vehicular Ad Hoc Networks"
subtitle: "Introduction to Cryptography, Course Project Report"
date: "December 2026"
---

**Arab Academy for Science, Technology and Maritime Transport (AASTMT)**

| Student | ID |
|---|---|
| Mohamed Ahmed Saeed Ahmed | 241005449 |
| Abdullah Zain Ali Eldawy | 241012613 |

**Group:** 5CY3  
**Course instructor:** Dr. Mahmoud Ahmed Shawky

**Abstract.** Vehicles broadcast safety beacons ten times per second. Receivers must be sure that each beacon comes from a registered vehicle and was not altered, yet nobody except an authority should learn which vehicle sent it. We propose CL-CPPA, a conditional privacy-preserving authentication scheme built only from Schnorr signatures, hashed ElGamal and a Chaum–Pedersen proof on the NIST P-256 curve. It is certificateless (no certificates, and the authority cannot sign for a vehicle) and pairing-free. Beyond existing certificateless schemes it adds one pseudonym per vehicle per epoch (a Sybil cap that does not rely on trusted hardware), tracing that a judge can verify, registration signatures that stop the authority from framing a vehicle, and a signed revocation list. A C++/OpenSSL implementation signs a beacon in 1.3 µs online and verifies it in 54.6 µs, about the cost of one ECDSA verification, with 77–175 bytes of overhead at 128-bit security. 62 automated tests and an OMNeT++ network simulation with five attacker types confirm the security claims and show the remaining limits.

# 1. Introduction and application scenario

A Vehicular Ad Hoc Network (VANET) connects vehicles with each other (V2V) and with roadside units (RSUs) over short-range radio (IEEE 802.11p / DSRC, range a few hundred metres). The most important application is cooperative safety: every vehicle broadcasts a *beacon* about ten times per second containing its position, speed, heading and events such as hard braking. Neighbouring vehicles use these beacons to warn the driver or to act automatically [1].

This creates three needs at the same time:

- **Trust.** A forged "emergency brake" beacon can cause an accident, so every receiver must check that a beacon comes from a legitimate vehicle and was not modified.
- **Privacy.** Beacons are broadcast in the clear, ten times per second, all day. If they carried a fixed identity, anyone with a cheap receiver could track every car.
- **Accountability.** A vehicle that deliberately sends false warnings must be identifiable by an authority, so that it can be punished and excluded.

Anonymity that can be lifted by an authority in case of misbehaviour is called **conditional privacy**. This project designs, analyses, implements and measures a conditional privacy-preserving authentication (CPPA) scheme for V2V beacons.

# 2. Problem statement and motivation

Three families of solutions exist, and each has a cost that motivates our design.

**PKI with pseudonym certificates** (the approach of IEEE 1609.2 [12]). Each vehicle holds many short-lived certificates and signs with ECDSA. It is standardised and fast, but each message carries a certificate, receivers must verify the certificate as well as the signature, and certificate management (issuing, storing and revoking thousands of certificates per vehicle) is heavy.

**Identity-based schemes.** The public key is derived from the (pseudo)identity, so no certificate is needed. However, the authority generates the whole private key, so it can sign in any vehicle's name (*key escrow*). Many such schemes also use bilinear pairings, which are several times slower than ordinary elliptic-curve operations; He et al. [7] showed that a CPPA scheme can avoid pairings.

**Certificateless schemes** [2] split the private key into a partial key from the authority and a secret chosen by the user. This removes certificates and key escrow at the same time. Recent certificateless VANET schemes [8, 9, 10] are efficient, but they share three gaps:

1. **Public-key replacement.** If the user's public key is not bound into the authority's partial key, an attacker may substitute a public key that cancels the partial key. Li et al. [10] show exactly this kind of break against an earlier certificateless VANET scheme.
2. **The authority is fully trusted.** Tracing results must be taken on faith, and nothing stops the authority from creating a key in a vehicle's name and framing it.
3. **Unlimited pseudonyms.** A vehicle that holds many valid pseudonyms can pretend to be many vehicles at once (a *Sybil attack*), for example to fake a traffic jam. Existing schemes rely on tamper-proof hardware to prevent this.

**Goal.** A scheme that keeps the efficiency of the best pairing-free certificateless designs, meets all eight course requirements, and closes these three gaps, with every performance claim backed by measurement.

# 3. System model and participating entities

| Entity | Role | Holds | Trusted for |
|---|---|---|---|
| **TA** (Trusted Authority) | issues pseudonyms, traces, revokes | master key $s$, CRL signing key $v$, issuance records | privacy (it can trace anyone); **not** trusted to be unable to frame (checked by a judge) |
| **RA** (Registration Authority, e.g. vehicle registration office) | certifies each vehicle's long-term key | its CA key | correct binding of real identity and long-term key; separate from the TA |
| **Vehicle** (OBU + tamper-proof device) | signs beacons, verifies others | long-term key $lsk$; per pseudonym $x$, $d$, $sk$; nonce counter | protecting its own keys |
| **RSU** | relays revocation lists | public values only | nothing (holds no secrets) |
| **Receiver** (any vehicle or RSU) | verifies beacons | public parameters, CRL, caches | nothing |
| **Judge** | checks tracing evidence in a dispute | public values | nothing |

**Communication.** Issuance runs between vehicle and TA over a confidential, mutually authenticated channel (TLS 1.3, or at a service point), in bulk for e.g. 24 hours of pseudonyms. Beacons are one-way radio broadcasts with no reply. The TA reaches RSUs over a wired backhaul.

**Time.** Time is divided into global **epochs** of $L = 300$ s. A pseudonym belongs to exactly one epoch, and all vehicles change pseudonym at the same moment. Clocks are synchronised to within $\Delta t = 1$ s (e.g. by GNSS).

# 4. Security and privacy requirements

The scheme must meet the eight requirements of the assignment:

| # | Requirement | Meaning for beacons |
|---|---|---|
| R1 | Message authentication | a receiver can check that a beacon comes from a registered vehicle |
| R2 | Privacy preservation | beacons reveal no private data about the vehicle's identity |
| R3 | Traceability | the TA can reveal the real identity behind a beacon when needed |
| R4 | Identity anonymity | no one else can learn the real identity |
| R5 | Unlinkability | an observer cannot tell that two beacons came from the same vehicle |
| R6 | Resistance to impersonation | no one can sign as another vehicle |
| R7 | Resistance to modification | any change to a beacon is detected |
| R8 | Resistance to replay | an old beacon cannot be re-sent and accepted |

We add three goals that address the gaps of Section 2: **Sybil resistance** (one valid pseudonym per vehicle at a time), **verifiable tracing** (the TA's result can be checked), and **non-framing** (the TA alone cannot make a vehicle appear guilty).

# 5. Proposed authentication scheme and protocol steps

## 5.1 Notation

| Symbol | Meaning | Size |
|---|---|---|
| $P, q$ | base point and prime order of NIST P-256 [11] | |
| $s$, $P_{pub} = sP$ | TA master key and public key | 32 B / 33 B |
| $v$, $V = vP$ | TA key for signing revocation lists (ECDSA) | |
| $RID$ | real identity (32 bytes) | 32 B |
| $ep$ | epoch index | 4 B |
| $x$, $X = xP$ | vehicle's secret value and its public point, fresh per pseudonym | |
| $PID = (PID_1, PID_2, ep)$ | pseudonym | 69 B |
| $d$ | partial private key from the TA | 32 B |
| $sk = x + d$, $PK$ | full signing key and public key | |
| $k$, $K = kP$ | signature nonce and commitment | |
| $\sigma$ | signature | 32 B |
| $t$ | timestamp in µs | 8 B |
| $H_1 \dots H_4$, $H_n$ | domain-separated hashes (SHA-256/512) and HMAC-SHA-512 nonce function | |

## 5.2 Setup (TA, once)

The TA picks $s, v$ at random inside a hardware security module and publishes $P_{pub} = sP$, $V = vP$, $L$ and $\Delta t$. These public parameters are pre-installed in every vehicle.

## 5.3 Phase A: pseudonym issuance

For each epoch $ep$ (done in bulk, e.g. 288 epochs = 24 h):

**Vehicle:**

1. Pick $x$ at random, compute $X = xP$.
2. Sign a registration statement with its RA-certified long-term key: $regSig = \mathrm{Sig}_{lsk}(\texttt{REG} \| RID \| X \| ep)$.
3. Send $(RID, X, ep, regSig)$.

**TA:**

1. Check the certificate and $regSig$; check that $RID$ is not revoked and that **no pseudonym was issued for $(RID, ep)$ before**.
2. Pick a fresh random $r$; compute $PID_1 = rP$.
3. $PID_2 = RID \oplus H_1(r P_{pub}, PID_1, ep)$.
4. $h_i = H_2(PID_1, PID_2, X, ep)$, which **binds the vehicle's $X$**.
5. $d = r + h_i s \bmod q$.
6. Store $(RID, ep, PID_1, X, regSig)$; return $(PID_1, PID_2, ep, d)$.

**Vehicle:** check $dP = PID_1 + h_i P_{pub}$, then set $sk = x + d$. The public key is
$$PK = X + PID_1 + h_i P_{pub} = sk \cdot P.$$

## 5.4 Phase B: signing

**Offline** (when idle): pick fresh randomness $\rho$, compute the nonce $k = H_n(sk, ctr \| \rho)$, increment $ctr$, and store $(k, K = kP)$.

**Online**, per beacon with payload $m$ at time $t$:

1. Take an unused $(k, K)$ and delete it.
2. $h = H_3(m, PID_1, PID_2, ep, X, K, t)$.
3. $\sigma = k + h \cdot sk \bmod q$.
4. Broadcast $M = (m, PID_1, PID_2, ep, X, K, \sigma, t)$.

Online signing needs only one hash and one modular multiplication; it has no elliptic-curve operation.

## 5.5 Phase C: verification

Cheap checks come first, so junk is dropped before any elliptic-curve work:

1. Points are valid and $\sigma \in [1, q-1]$.
2. Timestamp fresh: $|now - t| \le \Delta t$.
3. Epoch valid: $ep \cdot L - \Delta t \le now < (ep+1)L + \Delta t$.
4. $PID_1$ not on the current revocation list.
5. $(PID_1, K)$ not in the replay cache.

Then:

6. $PK = X + PID_1 + H_2(PID_1, PID_2, X, ep) \cdot P_{pub}$ (computed once per pseudonym and cached).
7. $h = H_3(m, PID_1, PID_2, ep, X, K, t)$.
8. Accept iff
$$\sigma P = K + h \cdot PK,$$
then add $(PID_1, K)$ to the replay cache.

**Cached mode.** After a receiver has seen one full beacon of a pseudonym, later beacons replace $(PID_1, PID_2, ep, X)$ by a 4-byte tag; a full beacon is sent every 10 beacons for newcomers.

**Batch verification.** For $n$ beacons the receiver picks secret random 80-bit weights $\delta_j$ and accepts all iff
$$\Big(\sum_j \delta_j \sigma_j\Big) P = \sum_j \delta_j K_j + \sum_j (\delta_j h_j)\, PK_j .$$
If the batch fails, it is split in halves to locate the bad beacons.

## 5.6 Phase D: verifiable tracing

Given a reported beacon, the TA computes $Z = s \cdot PID_1$ (which equals $r P_{pub}$) and $RID = PID_2 \oplus H_1(Z, PID_1, ep)$. It proves that $Z$ is correct with a Chaum–Pedersen proof [4] that $\log_P P_{pub} = \log_{PID_1} Z$: pick $w$, $A_1 = wP$, $A_2 = w\,PID_1$, $c = H_4(P, P_{pub}, PID_1, Z, A_1, A_2)$, $z = w + cs$. It hands $(RID, Z, A_1, A_2, z)$ and the stored $regSig$ to a judge.

**Judge:** checks $zP = A_1 + c P_{pub}$ and $z\,PID_1 = A_2 + cZ$, recomputes $RID$, checks $regSig$ on the $X$ in the beacon under the vehicle's RA-certified key, and verifies the beacon. If all pass, the vehicle cannot deny the beacon and the TA cannot have named the wrong vehicle.

## 5.7 Phase E: revocation

The TA marks $RID$ revoked and issues no more pseudonyms for it. For the current and every later epoch, it puts an 8-byte hash of that vehicle's $PID_1$ into a per-epoch revocation list (CRL), signs it with ECDSA under $V$, and sends it to the RSUs, which broadcast it. Receivers check the signature and drop beacons whose $PID_1$ is listed. The CRL contains no real identity.

## 5.8 Message formats

| Message | Fields (bytes) | Total |
|---|---|---|
| Issuance request | $RID$ 32, $X$ 33, $ep$ 4, $regSig$ 64 | 133 B |
| Issuance response | $PID_1$ 33, $PID_2$ 32, $ep$ 4, $d$ 32 | 101 B |
| Beacon, full | $PID_1$ 33, $PID_2$ 32, $ep$ 4, $X$ 33, $K$ 33, $\sigma$ 32, $t$ 8 | **175 B** + $m$ |
| Beacon, cached | tag 4, $K$ 33, $\sigma$ 32, $t$ 8 | **77 B** + $m$ |
| CRL | header 12, ECDSA 64, 8 per entry | 76 + 8n B |
| Tracing evidence | $Z, A_1, A_2$ 33 each, $z$ 32, $regSig$ 64 | 195 B |

# 6. Cryptographic primitives and mathematical details

## 6.1 Primitives

- **Elliptic curve:** NIST P-256 [11], 128-bit security, prime order (cofactor 1), points compressed to 33 bytes. Hard problems: ECDLP (from $Y = yP$, find $y$) and CDH (from $aP, bP$, find $abP$).
- **Schnorr signature** [3]: the Fiat–Shamir transform of the Schnorr identification protocol, a zero-knowledge proof of knowledge of a discrete logarithm. In our scheme it is used twice: the TA's partial key $d$ is a Schnorr signature on $(PID_1, PID_2, X, ep)$ with commitment $PID_1 = rP$, and each beacon is a Schnorr signature under $sk$.
- **Hashed ElGamal:** $PID_2 = RID \oplus H_1(rP_{pub}, \dots)$ encrypts $RID$ to the TA; only the holder of $s$ can compute $s\,PID_1 = rP_{pub}$ (a Diffie–Hellman value).
- **Chaum–Pedersen proof** [4]: zero-knowledge proof that two points share the same discrete logarithm, used for verifiable tracing.
- **ECDSA:** for the RA-certified long-term key ($regSig$) and for signing CRLs.
- **Hashes:** SHA-256 for masks and tags, SHA-512 reduced mod $q$ for scalars (negligible bias), each with its own domain-separation tag; HMAC-SHA-512 for nonces.

## 6.2 Correctness

*Partial key:* $dP = rP + h_i sP = PID_1 + h_i P_{pub}$.

*Full key:* $sk \cdot P = xP + dP = X + PID_1 + h_i P_{pub} = PK$.

*Signature:* $\sigma P = (k + h\,sk)P = K + h\,PK$.

*Tracing:* $s \cdot PID_1 = s r P = r P_{pub}$, so the TA recomputes the exact mask used at issuance and $PID_2 \oplus H_1(\dots) = RID$.

*Chaum–Pedersen:* $zP = wP + csP = A_1 + cP_{pub}$ and $z\,PID_1 = w\,PID_1 + cs\,PID_1 = A_2 + cZ$.

*Batch:* each valid beacon satisfies $\sigma_j P - K_j - h_j PK_j = \mathcal{O}$; multiplying by $\delta_j$ and summing gives the batch equation. If some beacon is invalid, the weighted sum is zero only with probability about $2^{-80}$ over the secret weights [6], so errors cannot be made to cancel.

## 6.3 Why each design choice

| Choice | Reason |
|---|---|
| $X$ inside $h_i$ | an attacker who replaces $X$ changes $h_i$, so the TA's $d$ no longer fits: public-key replacement fails |
| $sk = x + d$ | the TA knows $d$ but not $x$; the vehicle cannot make $d$ without $s$: neither can sign alone |
| $regSig$ stored by the TA | in a dispute the TA must show the vehicle's own signature on $X$; it cannot forge one for a key it made up |
| one pseudonym per $(RID, ep)$ | a vehicle has at most one valid pseudonym at a time, without trusting its hardware |
| $k = H_n(sk, ctr \| \rho)$ | unique if either the counter or the random generator works; a repeated $k$ would reveal $sk$ |
| replay cache of $(PID_1, K)$ | rejects copies inside the 1 s timestamp window |
| signed per-epoch CRL | authenticated, and bounded in size because each list covers one epoch |

# 7. Informal security analysis

The full analysis is in `docs/security-analysis.md`; this section summarises it. Claims marked **[T]** are demonstrated by the test suite (`build/test_cppa`, 62 checks, 0 failed) and **[S]** by the OMNeT++ simulation.

## 7.1 Attacker model

| Attacker | Capabilities |
|---|---|
| Passive eavesdropper | records all beacons in range |
| External active attacker (Dolev–Yao on the radio) | injects, drops, delays, replays, modifies, relays beacons; not registered |
| Malicious vehicle (insider) | knows its own keys (may break its own tamper-proof device), signs anything under its own pseudonyms, asks for extra pseudonyms |
| Colluding vehicles | pool all their keys |
| Compromised RSU | sees local traffic, withholds CRLs; holds no secrets |
| Malicious TA | knows $s$ and all partial keys; may try to frame vehicles or lie about traces |

These include the two standard certificateless adversaries [2]: **Type I** (may replace public keys, does not know $s$) and **Type II** (knows $s$, cannot replace keys).

## 7.2 Assumptions

ECDLP and CDH are hard on P-256; hashes behave as random oracles; the TA uses fresh uniform $r$ for every pseudonym and follows the one-per-epoch rule; the TA and the RA do not collude; a vehicle's tamper-proof device protects an *honest* vehicle's keys; clocks are synchronised within $\Delta t$; issuance is confidential.

## 7.3 Requirements

**R1 Message authentication.** Producing $\sigma$ with $\sigma P = K + h\,PK$ for a fresh challenge $h$ requires knowing $sk = \log_P PK$: by the forking argument [5], a forger answering two challenges for the same $K$ would reveal $sk$, contradicting ECDLP. A self-made pseudonym fails because $PK$ then contains $h_i P_{pub}$, and signing would need $s$. [T: pseudonym made without the TA is rejected] [S: 38,801 forged beacons, 0 accepted]

**R2 Privacy / R4 Anonymity.** $RID$ appears only inside $PID_2$. Removing the mask needs $H_1(rP_{pub}, \dots)$, and computing $rP_{pub} = rsP$ from $PID_1 = rP$ and $P_{pub} = sP$ is CDH. [T: real identity does not appear in the beacon bytes]

**R3 Traceability.** Only the holder of $s$ can compute $Z$; the Chaum–Pedersen proof makes the result checkable. [T: judge rejects a TA claim naming the wrong vehicle] [S: 3 of 3 misbehaving vehicles traced correctly, judge accepted 3 of 3]

**R5 Unlinkability.** Each pseudonym uses fresh $r$ and $x$, so $PID_1$, $X$ are independent random points and $PID_2$ looks random (R2); each signature uses a fresh $K$. All vehicles change pseudonym together, so a change does not single anyone out. *Limit:* beacons of one pseudonym are linkable for its 5-minute epoch, and position data can link trajectories across a change.

**R6 Impersonation.** Signing under another vehicle's pseudonym needs its $sk$; making a pseudonym needs $s$; replacing $X$ in a real pseudonym changes $h_i$. [T: public-key replacement on a real pseudonym is rejected]

**R7 Modification.** $H_3$ covers every field; any change alters $h$ and the equation fails. [T: modified $m$ / $t$ / $\sigma$ / $K$ / $X$ / $PID_1$ / $PID_2$ / $ep$ rejected] [S: 9,839 modified beacons, 0 accepted]

**R8 Replay.** Timestamp window (1 s), epoch check and replay cache. [T: replay 0.2 s later rejected by the cache; 5 s later rejected as stale] *Limit:* a receiver that never received the original has nothing in its cache, so a copy relayed to it within 1 s is accepted (relay attack). [S: 18% of replays accepted, each by a receiver that never received the original, because it was out of range or the radio lost it]

## 7.4 Further attacks

- **Malicious TA / key escrow.** The TA knows $d$ but not $x$, so it cannot sign under an existing pseudonym. It can create a new key $X'$ in a vehicle's name, but in a dispute it cannot produce the vehicle's $regSig$ on $X'$, so the judge rejects the accusation. [T: judge rejects it: no registration signature for $X'$]
- **Collusion.** $n$ partial keys $d_j = r_j + h_j s$ give $n$ equations in $n+1$ unknowns, so $s$ stays hidden, *if* each $r_j$ is fresh. [T: DEMO a TA that reuses $r$ leaks $s$]
- **Nonce reuse.** Two signatures with the same $k$ reveal $sk = (\sigma_1 - \sigma_2)/(h_1 - h_2)$. [T: DEMO] The hedged nonce prevents it unless the RNG fails *and* the counter is rolled back. [T: 64 signatures use 64 distinct nonces]
- **Sybil.** At most one pseudonym per vehicle per epoch, checked by the TA and by receivers. [T: second pseudonym for the same epoch refused] [S: TA refused 6 of 6 requests; beacons under a next-epoch pseudonym were rejected except in the 1 s tolerance before each epoch boundary, i.e. 5% with the simulation's 20 s epochs, 0.3% with $L = 300$ s]
- **Denial of service.** Cheap checks cost 0.1 µs, against 54.6 µs for a full verification; batch verification absorbs bursts. Well-formed fresh bogus beacons still cost one verification each.
- **False content from an insider.** A valid vehicle can sign a false warning; no signature scheme can detect lies. CL-CPPA makes it accountable: report, trace, judge, revoke. [S: the revoked vehicle's later beacons were 93% rejected; 7% were accepted before the CRL reached receivers]

## 7.5 Limitations

1. The TA can trace everyone (inherent to conditional privacy); threshold tracing is future work.
2. TA and RA together can frame a vehicle.
3. Linkability within an epoch; trajectory tracking.
4. Relay of fresh beacons within $\Delta t$ (the signature has no location).
5. Revocation latency: vehicles far from an RSU receive the CRL late (16–17 s in the simulation).
6. A compromised tamper-proof device exposes that vehicle's pseudonym keys (it can then be traced and revoked).
7. The analysis is informal; proof sketches for Type I and Type II unforgeability are in `docs/security-analysis.md` §5, but no full reduction was written.

# 8. Computational cost analysis

All costs are **measured** with OpenSSL 3.0.13 on P-256, on one core of an Intel i7-13650HX (median of ≥ 1000 runs). Full data: `docs/performance-analysis.md`, `results/`.

**Primitive costs (µs):** fixed-base scalar multiplication $T_f$ = 6.2; variable-base $T_v$ = 36.2; double multiplication $aP + bQ$ $T_{mm}$ = 42.9; point decompression $D$ = 10.1; hash $T_h$ = 0.88; ECDSA sign 20.2 / verify 55.4.

| Phase | Entity | Operations | Measured (µs) |
|---|---|---|---|
| Issuance request (per pseudonym) | Vehicle | $T_f + T_{sig}$ | 29.7 |
| Issue (per pseudonym) | TA | $T_{ver} + D + T_f + T_v + 2T_h$ | 117.0 |
| Install (per pseudonym) | Vehicle | $D + T_f + T_v + T_a + T_h$ | 56.3 |
| Precompute (per beacon) | Vehicle | $T_n + T_f$ | 12.5 |
| **Sign online** | Vehicle | $T_h$ + 1 mult mod $q$ | **1.3** |
| **Verify, key cached** | Receiver | cheap checks $+ D + T_{mm} + T_h$ | **54.6** |
| Verify, first beacon of a pseudonym | Receiver | $3D + T_{mm} + T_v + 3T_h$ | 115.7 |
| Batch verify, n = 100 (per beacon) | Receiver | one multi-scalar multiplication | **37.2** |
| Trace + proof | TA | $D + 2T_v + T_f + 2T_h$ | 104.6 |
| Check a trace | Judge | $5D + T_f + 3T_v + T_{ver}$ | 231.4 |

The operation-count model predicts every elliptic-curve-dominated measurement within 4%.

**Findings.**

- Online signing (1.3 µs) is 15× cheaper than ECDSA signing (20.2 µs); cached verification (54.6 µs) costs the same as one ECDSA verification (55.4 µs), without a certificate to check.
- **The textbook batch assumption fails in OpenSSL.** Papers assume an 80-bit multiplication costs about 80/256 of a full one. OpenSSL's constant-time multiplication costs the same for both, so the textbook batch method is about 60% *slower* than single verification. Computed as one multi-scalar multiplication it is 33–35% *faster* (37.2 µs per beacon at n = 100).
- With 100 neighbours at 10 Hz, verification costs 5.5% of one core singly or 3.7% batched.

**Comparison with published schemes** (operation counts as each paper states them; their timings are from other machines at 80-bit security, ours at 128-bit):

| Scheme | Sign | Verify one | Verify n |
|---|---|---|---|
| PCPA, Ming & Shen 2018 [8] | $1T_m$ | $4T_m$ | $4nT_m$ (no batch) |
| Li, Au, Ho, Wang 2019 [9] | $T_m + T_h$ ($T_m$ offline) | $3T_m + 3T_a + 2T_h$ | $(n+2)T_m + 3nT_a + 2nT_h$ |
| Li, Shen, Huang, Wu 2025 [10] | $3T_m + 2T_a$ | $2T_m + T_a + 3T_{bp}$ | $2nT_m + nT_a + 3T_{bp}$ |
| **CL-CPPA** | $T_h$ online ($1T_m$ offline) | $1T_{mm} \approx 2T_m$ (cached) | one multi-scalar multiplication |

**Network-level evaluation.** An OMNeT++ 6 simulation runs the real library in every vehicle (2 km road, 300 m range, 10 Hz beacons). Verification takes at most 3.3% of a desktop core with 200 vehicles. Under the assumption of an on-board unit 30× slower, single verification saturates at 200 vehicles (99% peak load, worst delay 268 ms), and batch verification lowers this to 75% and 170 ms (Figure 2).

![Decision of the real verifier for each kind of beacon (Attacks scenario, 3 runs, 60 honest vehicles)](../results/simulation/attacks.png){width=95%}

![Verification load and delay vs number of vehicles, hypothetical on-board unit 30× slower than the desktop CPU](../results/simulation/densityslowobu.png){width=95%}

# 9. Communication cost analysis

One authentication session is one broadcast beacon checked by its receivers; there is no reply, so the beacon is the whole session.

| Field | Bytes |
|---|---|
| $PID_1$ (compressed point) | 33 |
| $PID_2$ (masked identity) | 32 |
| $ep$ | 4 |
| $X$ (compressed point) | 33 |
| $K$ (compressed point) | 33 |
| $\sigma$ (scalar) | 32 |
| $t$ (µs timestamp) | 8 |
| **Full beacon overhead** | **175 B = 1400 bits** |
| **Cached mode** (tag 4 + $K$ + $\sigma$ + $t$) | **77 B = 616 bits** |

With a full beacon every 10 beacons, the average overhead is $(175 + 9 \times 77)/10 = 86.8$ B. The simulation measured exactly 150.8 B per beacon on the air (64 B payload + 86.8 B). The trade-off: a receiver that missed the last full beacon cannot verify cached ones until the next full beacon (3.4–3.8% of honest beacons in the simulation).

Issuance: 133 B request and 101 B response per pseudonym, so one day (288 pseudonyms) is about 67 KB plus one TLS handshake. A CRL is 76 + 8n bytes for n revoked vehicles.

For comparison, PCPA [8] reports 128 B per message and Li et al. 2025 [10] 516 B (583 B minus a 67-byte payload), both at 80-bit security; CL-CPPA's cached mode needs 77 B at 128-bit security.

# 10. Conclusion and potential future improvements

CL-CPPA meets all eight requirements. Unlinkability is met only partly: beacons of one pseudonym are linkable for one epoch, which is a deliberate trade-off for cheap cached verification. The scheme uses only elliptic-curve operations, hashes and ECDSA. Compared with existing certificateless VANET schemes, it adds a hardware-independent Sybil cap, verifiable tracing, protection against framing by the authority, and a specified revocation mechanism, while signing in 1.3 µs and verifying at the cost of one ECDSA verification. Every number in this report comes from the implementation, and the security claims are exercised by 62 automated tests and a network simulation.

**Future work.**

- A full game-based security proof (Type I and Type II unforgeability, anonymity) with exact reduction bounds.
- Threshold tracing: split $s$ among several authorities so that no single party can de-anonymise vehicles.
- Location-bound beacons or distance bounding against the relay attack; plausibility checks against false content.
- Silent periods or mix zones at epoch boundaries against trajectory tracking.
- Measurement on real on-board hardware, and a Veins/SUMO simulation with realistic radio contention and traffic.
- A post-quantum variant (lattice-based signatures), since ECDLP falls to quantum computers.

# 11. References

[1] M. Raya, J.-P. Hubaux, "Securing vehicular ad hoc networks," *Journal of Computer Security*, 15(1):39–68, 2007. doi:10.3233/JCS-2007-15103.

[2] S. S. Al-Riyami, K. G. Paterson, "Certificateless public key cryptography," *ASIACRYPT 2003*, LNCS 2894, pp. 452–473, Springer, 2003. doi:10.1007/978-3-540-40061-5_29.

[3] C. P. Schnorr, "Efficient signature generation by smart cards," *Journal of Cryptology*, 4(3):161–174, 1991. doi:10.1007/BF00196725.

[4] D. Chaum, T. P. Pedersen, "Wallet databases with observers," *CRYPTO '92*, LNCS 740, pp. 89–105, Springer, 1993.

[5] D. Pointcheval, J. Stern, "Security arguments for digital signatures and blind signatures," *Journal of Cryptology*, 13(3):361–396, 2000. doi:10.1007/s001450010003.

[6] M. Bellare, J. A. Garay, T. Rabin, "Fast batch verification for modular exponentiation and digital signatures," *EUROCRYPT '98*, LNCS 1403, Springer, 1998. doi:10.1007/BFb0054130.

[7] D. He, S. Zeadally, B. Xu, X. Huang, "An efficient identity-based conditional privacy-preserving authentication scheme for vehicular ad hoc networks," *IEEE Transactions on Information Forensics and Security*, 10(12):2681–2691, 2015. doi:10.1109/TIFS.2015.2473820.

[8] Y. Ming, X. Shen, "PCPA: A practical certificateless conditional privacy preserving authentication scheme for vehicular ad hoc networks," *Sensors*, 18(5):1573, 2018. doi:10.3390/s18051573.

[9] K. Li, M. H. Au, W. H. Ho, Y. L. Wang, "An efficient conditional privacy-preserving authentication scheme for vehicular ad hoc networks using online/offline certificateless aggregate signature," *Machine Learning for Cyber Security (ML4CS 2019)*, LNCS, Springer, 2019. doi:10.1007/978-3-030-31919-9_4.

[10] H. Li, C. Shen, H. Huang, C. Wu, "A certificateless aggregate signature scheme for VANETs with privacy protection properties," *PLOS ONE*, 20(2):e0317047, 2025. doi:10.1371/journal.pone.0317047.

[11] NIST SP 800-186, *Recommendations for Discrete Logarithm-based Cryptography: Elliptic Curve Domain Parameters*, National Institute of Standards and Technology, 2023.

[12] IEEE Std 1609.2, *IEEE Standard for Wireless Access in Vehicular Environments: Security Services for Application and Management Messages*.

# Appendix: reproducing the results

The code is at https://github.com/ZGxED/CL-CPPA-VANETs.

```
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
./build/test_cppa                                  # 62 checks
./build/bench_cppa results/bench.csv 2000          # benchmarks
cd simulation && ./run_all.sh all                  # OMNeT++ simulation
```
