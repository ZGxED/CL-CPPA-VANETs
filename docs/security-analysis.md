# Informal Security Analysis of CL-CPPA v2

This is an **informal** analysis, as the assignment asks: clear technical reasoning under stated assumptions, not a formal proof. Where a claim is demonstrated by the implementation, the matching line of `./build/test_cppa` is cited as **[T: …]**; network-level evidence from the OMNeT++ simulation is cited as **[S: …]** (results in `results/simulation/summary.md`). Scheme details: [`scheme.md`](scheme.md).

---

## 1. Attacker model

| Attacker | Knows / controls | Can do | Cannot do (by assumption) |
|---|---|---|---|
| **Passive eavesdropper** | every beacon on the air in its radio range; public parameters | record, correlate, analyse traffic | break ECDLP/CDH; read a TPD |
| **External active attacker** | the radio channel | inject, drop, delay, replay, modify beacons; relay them to other places | obtain partial keys from the TA (it is not registered) |
| **Malicious vehicle (insider)** | its own long-term key, its own pseudonyms and keys $x, d, sk$ (e.g. by breaking its own TPD) | sign anything under its own pseudonyms, lie in message content, try to get extra pseudonyms | learn $s$; get pseudonyms in another vehicle's name |
| **Colluding vehicles** | everything of several malicious vehicles, pooled | combine partial keys, share pseudonyms | as above |
| **Compromised RSU** | everything an RSU sees (it holds no secrets) | drop or delay CRLs, observe local traffic, inject beacons like an external attacker | forge CRLs (they are signed by the TA) |
| **Malicious TA** | master key $s$, issuance records, all partial keys $d$ | trace anyone, issue pseudonyms for any identity, claim false traces | learn a vehicle's $x$; forge a vehicle's long-term (RA-certified) signature |
| **Malicious TA + RA together** | both of the above | issue a long-term key in a vehicle's name and then frame it | (this is the residual trust assumption) |

In the certificateless literature, the two standard adversaries are:
- **Type I:** an outsider who can replace public keys but does not know $s$. Covered by the external attacker and malicious vehicles.
- **Type II:** an honest-but-curious or malicious TA that knows $s$ but cannot replace keys. Covered by the malicious TA.

## 2. Security assumptions

1. **ECDLP** is hard on P-256: from $Y = yP$ one cannot find $y$.
2. **CDH** is hard on P-256: from $aP, bP$ one cannot compute $abP$.
3. **Random oracle model (ROM):** $H_1..H_4$ behave like random functions. They are instantiated with SHA-256/SHA-512 with domain-separation tags. Collision resistance of SHA-2 is assumed.
4. **TA:** keeps $s$ in an HSM, uses fresh uniform $r$ for every pseudonym (F4), and follows the issuance policy (one pseudonym per vehicle per epoch). It is trusted for *privacy*, but not trusted to be unable to frame (that is checked, see A8).
5. **RA:** certifies each vehicle's long-term key correctly and does not collude with the TA.
6. **TPD:** protects $x$, $d$, $sk$, the nonce counter and the nonce pool of an honest vehicle. A malicious owner may break its own TPD (insider model).
7. **Clocks** are synchronised to within $\Delta t$ (1 s); epochs are globally known.
8. **Issuance** runs over a confidential channel (TLS 1.3 or a service point).

## 3. Requirement by requirement

### R1 Message authentication
- **Mechanism:** Schnorr signature under $sk = x + d$, with $PK = X + PID_1 + h_i P_{pub}$ derived from public values.
- **Why it holds:** producing $\sigma$ with $\sigma P = K + h\,PK$ for a fresh $h$ requires knowing $\log_P PK = sk$ (proof-of-knowledge property of Schnorr; a forger could be "rewound" to answer two challenges and would then reveal $sk$, which contradicts ECDLP). $PK$ itself is only valid if the TA issued $d$ for exactly $(PID_1, PID_2, X, ep)$.
- **Evidence:** [T: valid beacon is accepted], [T: pseudonym made without the TA is rejected], [S: 38,801 forged beacons, 0 accepted].
- **Limit:** authentication proves *who signed* (an anonymous registered vehicle), not that the content is *true* (see A-insider in §5).

### R2 Privacy preservation / R4 Identity anonymity
- **Mechanism:** $RID$ appears only as $PID_2 = RID \oplus H_1(r P_{pub}, PID_1, ep)$, a hashed-ElGamal encryption to the TA. No other field depends on $RID$.
- **Why it holds:** to remove the mask one needs $H_1$ on $rP_{pub} = rsP$; computing it from $PID_1 = rP$ and $P_{pub} = sP$ is CDH. In the ROM, without that input the mask is a uniformly random 32-byte string, so $PID_2$ reveals nothing about $RID$.
- **Evidence:** [T: real identity does not appear in the beacon bytes].
- **Limit:** the TA can unmask everyone (by design: conditional privacy). The *content* (position) can identify a car physically; that is outside the cryptographic scheme.

### R3 Traceability
- **Mechanism:** the TA computes $Z = s\,PID_1$ and $RID = PID_2 \oplus H_1(Z, PID_1, ep)$, then attaches a Chaum–Pedersen proof that $\log_P P_{pub} = \log_{PID_1} Z$.
- **Why it holds:** only the holder of $s$ can compute $Z$. The proof is sound (a TA that uses a wrong $Z$ cannot answer the hash challenge except with negligible probability), so a judge can check the result without trusting the TA.
- **Evidence:** [T: TA recovers the real identity from the pseudonym], [T: judge verifies DLEQ proof + vehicle's registration signature], [T: judge rejects a TA claim naming the wrong vehicle], [S: 3 of 3 insiders traced to the right vehicle, judge accepted 3 of 3].

### R5 Unlinkability
- **Mechanism:** each pseudonym uses a fresh $r$ (so fresh $PID_1$, $PID_2$) and a fresh $x$ (so fresh $X$). Every signature uses a fresh $K$. All vehicles change pseudonym at the same epoch boundary.
- **Why it holds (across pseudonyms):** $PID_1$, $X$ and $K$ are independent uniformly random points; $PID_2$ is a random-looking mask (R2). An observer cannot tell whether two pseudonyms belong to one vehicle without solving CDH.
- **Evidence:** [T: two epochs: PID1, PID2, X all different].
- **Limits (partial protection, stated honestly):** *(1)* within one epoch all beacons of a vehicle share $PID$ and $X$ by design, so they are linkable for $L$ = 5 minutes [T: LIMITATION within one epoch …]. *(2)* An observer can follow a car's trajectory across the pseudonym change (position continuity). Synchronised change reduces this but does not remove it.

### R6 Resistance to impersonation
- **Mechanism:** impersonating a vehicle means signing under its pseudonym (needs its $sk$), creating a pseudonym in its name (needs $s$, i.e. the TA), or, for the TA, making a pseudonym in its name that survives a dispute (needs the vehicle's RA-certified registration signature).
- **Evidence:** [T: vehicle signing under someone else's pseudonym is rejected], [T: public-key replacement on a real pseudonym is rejected], [T: …but in a dispute the judge rejects it: no registration signature by Alice for X'].

### R7 Resistance to message modification
- **Mechanism:** $h = H_3(m, PID_1, PID_2, ep, X, K, t)$ covers every field; changing any of them changes $h$ (collision resistance) and the check $\sigma P = K + h\,PK$ fails.
- **Evidence:** [T: modified field m / t / sigma / K / X / PID1 / PID2 / ep is rejected], [T: bit flip on the serialized wire message is rejected], [S: 9,839 modified beacons, 0 accepted (65% already stopped by the replay cache, the rest by the signature check)].

### R8 Resistance to replay
- **Mechanism:** three layers: the timestamp window ($|now - t| \le 1$ s), the epoch check, and a per-receiver replay cache of $(PID_1, K)$.
- **Evidence:** [T: replay 0.2 s later (inside delta t) is rejected by the cache], [T: replay 5 s later is rejected as stale], [S: of 8,688 replayed beacons, 32% rejected by the replay cache, 50% as stale].
- **Limit:** a receiver that **never heard the original** has nothing in its cache, so a replay that reaches it within $\Delta t$ is accepted. This is the relay (wormhole) attack [T: LIMITATION a fresh beacon relayed …], [S: 18% of replayed beacons accepted (replays delayed 0.1–2 s): every one by a receiver that never received the original, because it was out of range or the radio lost it].

## 4. Attack analysis

### A1 Signature forgery
- **Scenario / goal:** an outsider wants a beacon that verifies, e.g. a fake "emergency brake".
- **Mechanisms:** Schnorr signature; implicit certification of $PK$ by the TA's partial key.
- **Outcome:** fails. Two strategies exist. *(a)* Make up a pseudonym: choose $PID_1 = aP$, $X = bP$; then $PK = (a + b)P + h_i P_{pub}$ and signing needs $h_i s$, i.e. $s$. *(b)* Reuse a real pseudonym: needs that vehicle's $sk$. Both reduce to ECDLP (informally, by rewinding the forger on the hash challenge, the "forking" argument).
- **Remaining:** none under the assumptions.

### A2 Vehicle impersonation
Covered by R6 and A1. Additionally, the TA refuses issuance requests whose registration signature does not verify under the RA certificate for that $RID$ [T: request for an identity not certified by the RA refused], [T: request whose X does not match regSig refused].

### A3 Replay
Covered by R8. **Remaining:** relay to receivers that did not hear the original, within 1 s.

### A4 Message modification
Covered by R7. **Remaining:** none.

### A5 Man-in-the-middle
- **Scenario:** an attacker sits between vehicles and alters or substitutes traffic.
- **Analysis:** beacons are one-way broadcasts with no key exchange, so there is no session to hijack. A MITM can only drop (DoS), modify (A4), replay (A3) or relay. Substituting its own $X$ into a real pseudonym fails because $X$ is inside $h_i$ [T: public-key replacement … is rejected].
- **Remaining:** relay (see R8); dropping messages (no cryptographic defence).

### A6 Identity disclosure
Covered by R2/R4. An eavesdropper sees only $PID_1$, $PID_2$, $X$, $K$, $\sigma$; recovering $RID$ needs CDH. A malicious vehicle that knows its own $d$ learns nothing about $s$ or about other vehicles' masks.

### A7 Pseudonym linkability
Covered by R5. **Remaining:** linkable within an epoch; trajectory tracking. A silent period at epoch change is a known mitigation (future work).

### A8 Malicious TA / key escrow
- **What a malicious TA can do:** trace any pseudonym (by design). Issue fake pseudonyms for vehicles that do not exist (it is the issuing authority, so it can also create Sybils of its own).
- **What it cannot do:**
  - *Sign as an existing pseudonym:* it knows $d$ but not $x$ (ECDLP on $X$). So there is no key escrow, which is the main point of the certificateless design.
  - *Frame a real vehicle:* it can create $X'$ and a pseudonym for that vehicle's $RID$, and receivers will accept beacons under it [T: LIMITATION malicious TA CAN make a pseudonym …]. But in a dispute it must produce the vehicle's registration signature on $X'$, and it cannot [T: …judge rejects it].
  - *Blame the wrong vehicle:* the Chaum–Pedersen proof makes tracing checkable [T: judge rejects a TA claim naming the wrong vehicle], [T: judge rejects a wrong Z].
- **Remaining:** TA + RA collusion can frame; the TA alone can always break *privacy*.

### A9 Collusion attacks
- **Vehicles pooling partial keys:** each $d_j = r_j + h_j s$ adds one equation and one new unknown $r_j$, so $n$ keys give $n$ equations in $n + 1$ unknowns, and $s$ stays undetermined. This holds **only if every $r_j$ is fresh and uniform**. If the TA reuses $r$, two partial keys reveal $s$ [T: DEMO TA reusing r …]; biased $r$ allows lattice attacks. Hence assumption 4.
- **Vehicles sharing pseudonyms:** a vehicle can give its keys to an accomplice, but then the accomplice's messages trace back to the giver, which deters it.

### A10 Nonce leakage and reuse
- **Threat:** in any Schnorr-type signature, two signatures with the same $k$ reveal $sk = (\sigma_1 - \sigma_2)/(h_1 - h_2)$ [T: DEMO one reused nonce reveals the signing key]. Even a small bias in $k$ leaks $sk$ over many signatures.
- **Mechanism:** $k = \text{HMAC-SHA-512}(sk, ctr \| \rho) \bmod q$: 512-bit output (negligible bias), a monotonic counter (unique even if the RNG fails), fresh randomness $\rho$ (unique even if the counter is rolled back, e.g. by a TPD reset). Precomputed $(k, K)$ pairs are deleted after use.
- **Evidence:** [T: 64 signatures use 64 distinct nonces K].
- **Remaining:** if *both* the RNG fails *and* the counter is rolled back, a nonce can repeat; also physical side channels on the TPD (out of scope).

### A11 Sybil attacks
- **Threat:** one vehicle appears as several (fake traffic jam, outvoting honest cars).
- **Mechanism:** epoch-bound pseudonyms: the TA issues at most one pseudonym per $(RID, ep)$, and receivers accept a pseudonym only in its epoch (±1 s grace).
- **Evidence:** [T: second pseudonym for the same (RID, ep) refused], [T: beacon used outside its pseudonym's epoch is rejected], [S: extra pseudonym refused at the TA in 6 of 6 attempts; beacons under the next epoch's pseudonym 95% rejected as "wrong epoch", 5% accepted, exactly the 1 s grace in a 20 s simulation epoch (0.3% with L = 300 s)].
- **Remaining:** within the ±1 s grace at an epoch boundary a vehicle briefly has two valid pseudonyms. A malicious TA can still create Sybils (A8).

### A12 Denial of service
- **Threat:** flood receivers with bogus beacons so they spend all their CPU on verification.
- **Mechanisms:** cheap checks first (0.1 µs: timestamp, epoch, CRL, replay, scalar range) before any elliptic-curve work (54.6 µs); batch verification absorbs bursts (37.2 µs/beacon); after a failed batch the receiver falls back to verifying singly.
- **Remaining:** a flood of *well-formed fresh* bogus beacons still costs one verification each; radio jamming cannot be stopped by cryptography. In the simulation, verification of honest traffic takes at most 3.3% of a desktop core with 200 cars on a 2 km road; a hypothetical 30× slower on-board unit reaches 99% peak load there (88% mean), where batch verification lowers it to 75% peak and cuts the worst delay from 268 ms to 170 ms [S: Density, DensitySlowObu]. Spare capacity is therefore small on slow hardware, which is what a flooding attacker would exploit.

### Insider sending false content (extra)
A registered vehicle can sign a **true signature on a false message** (e.g. "ice on road"). No signature scheme can detect lies; plausibility checks must. The scheme's role is accountability: such a beacon can be reported, traced with a proof, and the vehicle revoked through a signed CRL [S: the false warning is accepted (99.7%, as expected), reported, traced, judged and revoked; of the revoked vehicle's later beacons 93% are rejected ("revoked", or "unknown tag" for cached-mode beacons whose full beacon was refused)].

## 5. Proof sketch (Type I / Type II), not a formal proof

**Unforgeability game (EUF-CMA for certificateless signatures, simplified).** The challenger runs Setup. The adversary may: create vehicles, obtain partial keys or secret values of vehicles other than the target, replace public keys $X$ (Type I only), and obtain signatures on messages of its choice. It wins if it outputs a valid beacon for the target pseudonym on a message never signed.

- **Type I (no $s$, may replace $X$).** Put the ECDLP challenge $Y$ into $P_{pub}$ and simulate partial keys by programming $H_2$: choose $d$ and $h_i$ first, then set $PID_1 = dP - h_i P_{pub}$. Given a forgery, rewind the adversary with a different answer to $H_3$ (forking lemma). Two forgeries with the same $K$ give $sk^* = \log_P PK^*$. If the adversary knows $x'$ for the $X'$ it used, it now knows $\log_P(PID_1 + h_i P_{pub})$; forking a second time on $H_2$ (same $PID_1, X'$, different $h_i$) yields $s = \log_P Y$. Binding $X$ into $h_i$ is what makes this second fork possible.
- **Type II (knows $s$, cannot replace keys).** Put the ECDLP challenge into the target's $X$; the simulator knows $s$ and can create $d$. Forking on $H_3$ gives $sk^* = x + d$, hence $x = \log_P X$.
- **Anonymity game.** The adversary picks $RID_0, RID_1$ and gets a pseudonym of $RID_b$. In the ROM its view is independent of $b$ unless it queries $H_1$ on $rsP$, which solves CDH on $(PID_1, P_{pub})$.

**Status:** these sketches follow the standard pattern for Schnorr-based certificateless signatures. A full proof (exact reduction losses, the nonce derivation modelled as a random oracle, the multi-user setting) has **not** been written or checked, and is future work.

## 6. Limitations and open issues

1. **The TA can trace everyone.** Conditional privacy requires a trusted authority. Splitting $s$ among several authorities (threshold tracing) is future work.
2. **TA + RA collusion** can frame a vehicle.
3. **Linkability within an epoch** (5 min) and **trajectory tracking** across epochs.
4. **Relay of fresh beacons** within $\Delta t$ to receivers that missed the original.
5. **False content** from valid insiders is not detected by cryptography.
6. **TPD compromise** exposes that vehicle's preloaded pseudonym keys (it can then be traced and revoked).
7. **Revocation latency:** between misbehaviour and CRL reception, beacons are still accepted [S: report → signed CRL 1 s (modelled trace delay); more than half of the cars install it at once, but cars outside the coverage of the 3 RSUs (60% of the 3 km road) get it only when they pass one, the last 16–17 s after the report. 7% of the revoked vehicle's beacons were still accepted in that window].
8. **CRL distribution** depends on RSU coverage; a compromised RSU can withhold CRLs (it cannot forge them).
9. **Formal security proof** not done; the arguments above are informal.
10. **Measurements** are from a desktop CPU; on-board hardware is slower.
