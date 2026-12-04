# CL-CPPA v2: Corrected Scheme Specification

Certificateless, pairing-free, conditional privacy-preserving authentication for VANETs.

This version keeps v1's core (key structure, pseudonyms, Schnorr signature, batch verification, tracing) and fixes 14 problems found in a review of v1. Each change is tagged with its finding (F1–F14); §9 lists them. Every equation here is executed in [`prototype/scheme_v2.py`](../prototype/scheme_v2.py).

---

## 1. Entities

| Entity | Role | Holds | Trusted for |
|---|---|---|---|
| **TA** (Trusted Authority) | issues pseudonyms, traces, revokes | master key $s$, CRL key $v$, issuance records | privacy (it can trace anyone) and honest issuance; **not** trusted to be unable to frame (F1, F7) |
| **RA** (Registration Authority, e.g. vehicle registration office) | certifies each vehicle's long-term key at registration | its CA key | correct binding $RID \leftrightarrow LPK$; administratively separate from TA (F1) |
| **OBU + TPD** (vehicle) | signs beacons | $lsk$, per-pseudonym $x$, $d$, $sk$, nonce counter | protecting its own keys |
| **RSU** | relays CRLs, verifies beacons | public values only | nothing (no secrets) |
| **Receiver** (any vehicle or RSU) | verifies | $params$, CRL, caches | nothing |

## 2. Notation

| Symbol | Meaning | Size |
|---|---|---|
| $E, P, q$ | NIST P-256 curve, base point, prime group order (cofactor 1) | |
| $s, P_{pub} = sP$ | TA master key / public key | 32 B / 33 B |
| $v, V = vP$ | TA key for signing CRLs (ECDSA) | 32 B / 33 B |
| $lsk, LPK$ | vehicle long-term key pair, certificate from RA | |
| $RID$ | real identity, padded to 32 bytes | 32 B |
| $L$ | epoch length (proposed 300 s) | |
| $ep$ | global epoch index; a pseudonym for $ep$ is valid in $[ep\cdot L, (ep+1)L)$ | 4 B |
| $x, X = xP$ | vehicle secret value / its public point, fresh per pseudonym | 32 B / 33 B |
| $r$ | TA's fresh random value per pseudonym | |
| $PID = (PID_1, PID_2, ep)$ | pseudonym | 33 + 32 + 4 B |
| $d$ | partial private key | 32 B |
| $sk = x + d$, $PK = X + PID_1 + h_i P_{pub}$ | full signing key / public key | |
| $k, K = kP$ | per-signature nonce / commitment | 32 B / 33 B |
| $t$ | timestamp, 64-bit (e.g. microseconds) | 8 B |
| $\Delta t$ | freshness window (proposed ≤ 1 s) | |
| $\sigma$ | signature scalar | 32 B |

**Encoding and hashes (F9).** Points are SEC1-compressed (33 B), scalars and integers fixed-width big-endian, $m$ is prefixed with its 4-byte length. Each hash has its own tag:

| Hash | Definition | Output |
|---|---|---|
| $H_1(Z, PID_1, ep)$ | SHA-256(`CLCPPA-H1` ‖ …) | 32 B mask |
| $H_2, H_3, H_4$ | SHA-512(`CLCPPA-Hx` ‖ …) mod $q$ | $\mathbb{Z}_q^*$ |
| $H_n(sk, ctr \| \rho)$ | HMAC-SHA-512 keyed with $sk$, mod $q$ | nonce in $\mathbb{Z}_q^*$ |
| $H_{tag}(PID_1, PID_2, X, ep)$ | SHA-256(`CLCPPA-TAG` ‖ …), first 4 B | 4 B tag |

## 3. Setup (TA, once)

1. Pick $s, v \leftarrow_\$ \mathbb{Z}_q^*$ inside an HSM. Compute $P_{pub} = sP$, $V = vP$.
2. Publish $params = (E, P, q, P_{pub}, V, L, \Delta t, H_1..H_4, H_n, H_{tag})$. These are pre-installed in every TPD.

## 4. Protocol

```mermaid
sequenceDiagram
    participant V as Vehicle (OBU/TPD)
    participant TA
    participant R as Receiver (vehicle/RSU)
    Note over V,TA: Phase A: issuance, in bulk, over TLS 1.3 or at a service point
    V->>TA: RID, X, ep, regSig = Sig_lsk(REG‖RID‖X‖ep), cert_LT
    TA->>TA: check cert, regSig, not revoked, none issued for (RID, ep)
    TA->>V: PID1, PID2, ep, d
    V->>V: check dP = PID1 + h_i·Ppub, sk = x + d
    Note over V: Phase B: precompute (k, K); sign online
    V-->>R: beacon M = (m, PID1, PID2, ep, X, K, σ, t), broadcast
    Note over R: Phase C: cheap checks, then σP = K + h·PK
    R->>TA: report misbehaving M
    Note over TA: Phase D: Z = s·PID1, RID, DLEQ proof
    TA-->>R: Phase E: signed per-epoch CRL, via RSUs
```

### Phase A: pseudonym issuance (F1, F4, F6, F11)

Runs over mutually authenticated TLS 1.3 (vehicle uses its RA certificate) or at a service point, for a batch of epochs at once (e.g. the next 24 h = 288 epochs). For each epoch $ep$:

**Vehicle (in TPD):**
1. $x \leftarrow_\$ \mathbb{Z}_q^*$, $X = xP$.
2. $regSig = \mathrm{Sig}_{lsk}(\texttt{"REG"} \| RID \| X \| ep)$.
3. Send $(RID, X, ep, regSig)$ (and $cert_{LT}$ once per session).

**TA:**
1. Check $cert_{LT}$ and $regSig$; check $RID$ is not revoked and **no pseudonym was issued for $(RID, ep)$ yet**.
2. $r \leftarrow_\$ \mathbb{Z}_q^*$ from the HSM's CSPRNG; never reused (F4).
3. $PID_1 = rP$.
4. $PID_2 = RID \oplus H_1(r \cdot P_{pub}, PID_1, ep)$.
5. $h_i = H_2(PID_1, PID_2, X, ep)$.
6. $d = r + h_i\, s \bmod q$.
7. Store $(RID, ep, PID_1, X, regSig)$. Return $(PID_1, PID_2, ep, d)$.

**Vehicle:**
1. Check $dP \stackrel{?}{=} PID_1 + h_i P_{pub}$; reject otherwise.
2. $sk = x + d \bmod q$. Optionally store $PK = X + PID_1 + h_i P_{pub}$.

*Correctness:* $dP = rP + h_i sP = PID_1 + h_i P_{pub}$, so $sk \cdot P = X + PID_1 + h_i P_{pub} = PK$.

### Phase B: signing (F3)

**Offline, per pseudonym (TPD):** for $j = 1..N$: $\rho_j \leftarrow_\$ \{0,1\}^{256}$, $k_j = H_n(sk, ctr \| \rho_j)$, $ctr \leftarrow ctr + 1$, $K_j = k_j P$. Store $(k_j, K_j)$.

**Online, per beacon:**
1. Take an unused $(k, K)$ and delete it from the pool.
2. $h = H_3(m, PID_1, PID_2, ep, X, K, t)$.
3. $\sigma = k + h \cdot sk \bmod q$.
4. Broadcast $M = (m, PID_1, PID_2, ep, X, K, \sigma, t)$.

Online cost is one hash, one multiplication and one addition mod $q$; no elliptic-curve operation.

### Phase C: verification (F2, F6, F10)

Checks are ordered cheapest first, so bogus messages are dropped before any EC operation.

1. Decode; reject if $PID_1, X, K$ are not valid points or are $\mathcal{O}$, or if $\sigma \notin [1, q-1]$.
2. $|now - t| \le \Delta t$.
3. $ep \cdot L - \Delta t \le now < (ep+1)L + \Delta t$ (epoch-bound pseudonym).
4. $H(PID_1)$ not in the current CRL.
5. $(PID_1, K)$ not in the replay cache.
6. $PK$: look up by $tag = H_{tag}(PID_1, PID_2, X, ep)$; if missing, $h_i = H_2(PID_1, PID_2, X, ep)$, $PK = X + PID_1 + h_i P_{pub}$, store.
7. $h = H_3(m, PID_1, PID_2, ep, X, K, t)$.
8. Accept iff $\sigma P = K + h \cdot PK$. Then add $(PID_1, K)$ to the replay cache.

*Correctness:* $\sigma P = kP + h\,sk\,P = K + h\,PK$.

Expanded (v1 form, no cache): $\sigma P = K + h(X + PID_1) + (h\,h_i) P_{pub}$.

**Batch verification** of $n$ messages that passed steps 1–6. The verifier picks secret $\delta_j \leftarrow_\$ [1, 2^{80}]$ and accepts iff

$$\Big(\sum_j \delta_j \sigma_j\Big) P = \sum_j \delta_j K_j + \sum_j (\delta_j h_j)\, PK_j .$$

Without the $PK$ cache, the last sum is $\sum_j (\delta_j h_j)(X_j + PID_{1,j}) + \big(\sum_j \delta_j h_j h_{i,j}\big) P_{pub}$. A batch containing an invalid signature passes with probability at most about $2^{-80}$ (small-exponent test). If the batch fails, split it in halves and repeat to find the bad messages; below about 8 messages, verify singly.

### Phase D: verifiable tracing (F1, F7)

Input: a reported message $M$.

**TA:**
1. $Z = s \cdot PID_1$ (equals $r \cdot P_{pub}$).
2. $RID = PID_2 \oplus H_1(Z, PID_1, ep)$.
3. Proof that $Z$ is correct (Chaum–Pedersen): $w \leftarrow_\$ \mathbb{Z}_q^*$, $A_1 = wP$, $A_2 = w\,PID_1$, $c = H_4(P, P_{pub}, PID_1, Z, A_1, A_2)$, $z = w + c\,s$.
4. Output $(RID, Z, A_1, A_2, z)$ and the stored $regSig$ for $(RID, ep)$.

**Judge (anyone):**
1. Check $zP = A_1 + c\,P_{pub}$ and $z\,PID_1 = A_2 + c\,Z$.
2. Recompute $RID = PID_2 \oplus H_1(Z, PID_1, ep)$.
3. Check $regSig$ on $(\texttt{"REG"} \| RID \| X \| ep)$ under the vehicle's RA-certified $LPK$, where $X$ is taken from $M$.
4. Check the signature on $M$ (Phase C).

If all pass: the vehicle registered $X$ itself, the TA bound $X$ to that vehicle's $RID$, and $M$ was signed with $x + d$. The vehicle cannot deny it, and the TA cannot point at the wrong vehicle.

### Phase E: revocation (F8)

1. TA marks $RID$ revoked and issues it no further pseudonyms.
2. For each epoch from now until the vehicle's last preloaded epoch, the TA puts $\mathrm{trunc}_8(\mathrm{SHA\text{-}256}(PID_1))$ of the revoked vehicle's pseudonym for that epoch into $CRL_{ep}$ (found from the issuance records).
3. $CRL_{ep} = (ep, version, entries, \mathrm{ECDSA}_v(\dots))$, distributed by RSUs. Receivers check it under $V$ and drop it after epoch $ep$.

## 5. Message formats and sizes

| Message | Fields (bytes) | Total |
|---|---|---|
| Issuance request, per pseudonym | $RID$ 32, $X$ 33, $ep$ 4, $regSig$ 64 (ECDSA $r\|s$) | **133 B** (+ certificate once per session) |
| Issuance response, per pseudonym | $PID_1$ 33, $PID_2$ 32, $ep$ 4, $d$ 32 | **101 B** |
| Beacon, full | $PID_1$ 33, $PID_2$ 32, $ep$ 4, $X$ 33, $K$ 33, $\sigma$ 32, $t$ 8 | **175 B** + $m$ |
| Beacon, cached mode | $tag$ 4, $K$ 33, $\sigma$ 32, $t$ 8 | **77 B** + $m$ |
| CRL | $ep$ 4, version 4, count 4, ECDSA 64, 8 B per entry | **76 + 8n B** |
| Tracing evidence | $Z$ 33, $A_1$ 33, $A_2$ 33, $z$ 32 (+ $regSig$ 64) | **131 B** (+64) |
| Public parameters | $P_{pub}$ 33, $V$ 33, $L$ 4, $\Delta t$ 4 (curve fixed) | **74 B**, pre-installed |

With a 4-byte timestamp, the beacons are 171 B and 73 B; 171 B matches v1's figure (F12).

**Cached mode:** after a receiver has seen one full beacon of a pseudonym, the sender may omit $PID$ and $X$ and send the tag. A receiver without a cache entry cannot verify, so the sender sends a full beacon every $N$ beacons. With $N = 10$ the average is $(175 + 9 \times 77)/10 = 86.8$ B per beacon.

**One authentication session** (one beacon authenticated by one receiver): 175 B on first contact with a pseudonym, 77 B afterwards. There is no reply, so this is the whole session.

## 6. Security assumptions

- ECDLP and CDH are hard on P-256.
- $H_1..H_4$ are modelled as random oracles; SHA-256/512 and HMAC-SHA-512 are collision-resistant and pseudorandom.
- The TPD protects $x$, $d$, $sk$, $ctr$ and the nonce pool; the TA and RA are not both malicious.
- Clocks are synchronised to within $\Delta t$.
- Issuance runs over a confidential channel.

The arguments built on these are **informal**. A game-based proof for Type I adversaries (can replace public keys, does not know $s$) and Type II adversaries (knows $s$, cannot replace keys) is planned as part of the security analysis, as a sketch rather than a full reduction.

## 7. Operation counts

$T_m$: P-256 scalar multiplication · $T_s$: 80-bit scalar multiplication · $T_a$: point addition · $T_h$: hash · $T_{sig}, T_{ver}$: ECDSA sign/verify. Modular arithmetic mod $q$ is listed but expected to be negligible. This table only counts operations. Measured times, and a check that these counts predict them, are in [`performance-analysis.md`](performance-analysis.md). Note: with OpenSSL, $T_s \approx T_m$ (constant-time multiplication), so the batch formula below is only faster than single verification when computed as one multi-scalar multiplication.

| Operation | Entity | Count |
|---|---|---|
| Issuance (per pseudonym) | Vehicle | $3T_m + T_{sig} + T_h + 2T_a$ |
| | TA | $T_{ver} + 2T_m + 2T_h$ |
| Precompute (per beacon) | Vehicle | $T_m + T_h$ |
| Sign online | Vehicle | $T_h$ + 1 mult + 1 add mod $q$ |
| Verify, cached $PK$ | Receiver | $2T_m + T_a + T_h$ |
| Verify, first beacon of a pseudonym | Receiver | $3T_m + 3T_a + 3T_h$ |
| Batch verify $n$, cached $PK$ | Receiver | $(n+1)T_m + nT_s + 2nT_a + nT_h$ |
| Tracing | TA | $3T_m + 2T_h$ |
| Checking a trace | Judge | $4T_m + 2T_a + 2T_h + T_{ver}$ (+ one beacon verify) |
| Revocation | TA | records lookup + $n T_h + T_{sig}$ per CRL |
| | Receiver | $T_{ver}$ per CRL; a hash-set lookup per beacon |

## 8. Requirements compliance (official list)

| # | Requirement | Mechanism | Status | Limits |
|---|---|---|---|---|
| 1 | Message authentication | Schnorr signature under $sk = x + d$; $PK$ implicitly certified by the TA's partial key | Met (informal argument, ECDLP + ROM) | — |
| 2 | Privacy preservation | $RID$ appears only masked in $PID_2$; no other identifying field | Met against everyone but the TA | TA can trace everyone by design; position in $m$ is outside the scheme |
| 3 | Traceability | $RID = PID_2 \oplus H_1(s\,PID_1, PID_1, ep)$, publicly verifiable via DLEQ proof | Met | requires the TA's records for revocation |
| 4 | Identity anonymity | unmasking needs $r P_{pub}$ = CDH of $(PID_1, P_{pub})$ | Met (CDH + ROM) | — |
| 5 | Unlinkability | fresh $r$, $x$ per pseudonym; synchronised epoch change | **Partial**: across pseudonyms only | beacons of one pseudonym are linkable; trajectories can link across pseudonyms |
| 6 | Impersonation resistance | forging needs $sk$; a pseudonym needs a TA partial key bound to $X$; framing blocked by $regSig$ | Met | TA + RA collusion; compromised TPD |
| 7 | Modification resistance | $H_3$ covers $m, PID, X, K, t$ | Met | — |
| 8 | Replay resistance | timestamp window + epoch check + $(PID_1, K)$ replay cache | Met | relay of a fresh beacon to another location within $\Delta t$ |
| + | Non-repudiation (extra) | $regSig$ + DLEQ evidence chain | Met | TA + RA collusion |

## 9. Changes from v1

| Change | Finding | Effect |
|---|---|---|
| $regSig$ by RA-certified long-term key; TA stores it | F1 | TA can no longer frame a vehicle |
| Replay cache of $(PID_1, K)$ | F2 | replays within $\Delta t$ rejected |
| Nonce $k = H_n(sk, ctr\|\rho)$, precomputed pool | F3 | offline signing really is possible; robust to RNG failure or counter rollback |
| $r$ from HSM CSPRNG; one issuance per $(RID, ep)$ | F4, F6 | protects $s$; caps pseudonyms |
| $T_{exp}$ → global epoch $ep$, epoch check | F5, F6 | no fingerprint; one valid pseudonym per vehicle |
| $H_1$ input now includes $PID_1$ | F9 | binds the mask to the pseudonym |
| DLEQ proof in tracing | F7 | tracing is publicly checkable |
| Signed per-epoch CRL, 8-byte entries | F8 | authenticated, bounded revocation |
| Tags, fixed encodings, SHA-512 reductions | F9 | unambiguous hashing |
| Point and scalar validation | F10 | rejects malformed input |
| PK cache, 8-byte $t$, tag in cached mode | F12 | 2 $T_m$ verify; corrected sizes |
