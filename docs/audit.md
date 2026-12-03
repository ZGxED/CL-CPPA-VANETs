# Cryptographic Design Audit of CL-CPPA v1

**Scope:** the scheme as written in `README.md` (v1; the original file `CL-CPPA_ ECC Authentication Scheme for VANETs.md` is not in the repo, only its `:Zone.Identifier` leftover).
**Date:** 2026-12-03.
**Result:** the core design is mathematically correct and is kept. Fourteen problems were found; none needs a redesign. The corrected scheme is in [`scheme.md`](scheme.md) (v2).

**How claims were checked.** Equations were checked algebraically and by running them on P-256 in [`prototype/scheme_v2.py`](../prototype/scheme_v2.py) (20 checks, all passing; run `python3 -I prototype/scheme_v2.py`). Security statements below are **informal arguments**, not proofs. Where a statement depends on an assumption, the assumption is named.

Severity: **High** = a security requirement the README claims does not hold · **Medium** = weakness that matters in deployment or contradicts a stated property · **Low** = specification gap · **Doc** = wrong number or claim, no security impact.

---

## 1. What is correct in v1 (verified)

| Item | Check | Status |
|---|---|---|
| Partial key check $dP = PID_1 + h_i P_{pub}$ | $dP = rP + h_i sP$ | ✅ algebra + prototype |
| Signature equation $\sigma P = K + h(X+PID_1) + (h\,h_i)P_{pub}$ | $\sigma P = kP + h(x+r+h_i s)P$ | ✅ algebra + prototype |
| Batch equation with random weights $\delta_j$ | linear combination of the single equations | ✅ algebra + prototype (also rejects a batch with one bad signature) |
| Tracing $RID = PID_2 \oplus H_1(s\cdot PID_1 \,\|\, T)$ | $s\cdot PID_1 = srP = r\cdot P_{pub}$ | ✅ prototype |
| Public-key replacement (Type I) | $X$ is an input of $h_i$, so changing $X$ changes $h_i$ and the old $d$ no longer fits | ✅ prototype: a self-made pseudonym is rejected |
| TA cannot recover the full key | $sk = x + d$; the TA knows $d$ but $x$ needs the ECDLP of $X$ | ✅ (under ECDLP) |
| Vehicle collusion does not reveal $s$ | $n$ partial keys give $n$ equations $d_j = r_j + h_j s$ in $n+1$ unknowns | ✅ **only if every $r_j$ is uniform and fresh** (see F4) |

**Is it genuinely certificateless?** Yes, in the Al-Riyami–Paterson sense: the full private key combines a user-chosen secret $x$ with a TA-issued partial key $d$, and no certificate is transmitted. Technically, the partial key is a **Schnorr signature by the TA** on $(PID_2, X, T)$ with commitment $PID_1$. That makes the public key *implicitly certified* (no explicit certificate is checked, but a wrong $X$ makes every signature fail). Binding $X$ into the partial key corresponds to the "binding technique" that Al-Riyami and Paterson describe for reaching Girault's trust level 3 *[to verify in the paper]*. In v1 that level is **not** fully reached, because nothing stops the TA from binding a second key to the same identity (F1).

---

## 2. Findings

### F1 · High · A malicious TA can frame a vehicle (non-repudiation claim is false)

- **Problem.** README: "The TA cannot frame it, because it cannot produce σ without x." That is true only for pseudonyms the vehicle requested. The TA can pick its own $x'$, set $X' = x'P$, create a new pseudonym $(PID_1', PID_2' = RID \oplus \dots)$ for the victim's $RID$, compute $d'$ and sign with $x' + d'$. Tracing that message returns the victim's $RID$.
- **Implication.** Non-repudiation fails against a malicious TA, and with it the main argument for a certificateless design. Key escrow of the *signing capability* is still present for new pseudonyms.
- **Fix.** At issuance the vehicle signs $regSig = \mathrm{Sig}_{lsk}(\texttt{"REG"} \| RID \| X \| ep)$ with a long-term key whose certificate comes from a **Registration Authority (RA) administratively separate from the TA** (for example the vehicle registration office). The TA stores $regSig$. In a dispute the TA must show $regSig$ for the $X$ in the disputed message; for a key it made itself it cannot. Residual trust: if the RA and TA collude, framing is possible again → stated as a limitation.
- **Changed:** Phase A (request, TA checks, records), Phase D (evidence chain).

### F2 · High · Replay inside the freshness window succeeds

- **Problem.** The only replay defence is $|now - t| \le \Delta t$. Any beacon re-broadcast within $\Delta t$ passes every check.
- **Implication.** Requirement 8 (replay resistance) is only partly met. With $\Delta t$ of a few hundred milliseconds or more, a replayed "emergency brake" message is accepted.
- **Fix.** Every verifier keeps a replay cache of $(PID_1, K)$ pairs seen in the last $\Delta t$ (plus clock skew) and rejects duplicates. $K$ is unique per signature (F3), so honest messages never collide. Memory: about 10 beacons/s × neighbours × $\Delta t$ entries.
- **Remaining:** relay of a *fresh* message to another place (wormhole) is not prevented → F13.
- **Changed:** Phase C step 5.

### F3 · Medium · Nonce $k = H(sk\|m\|t)$ contradicts precomputation; reduction bias; fault attacks

- **Problem.** (a) $k$ depends on $m$, so $K = kP$ cannot be computed before the message exists; the claim "≈0 ms online signing" is false for v1. (b) "$H$" is unspecified; a 256-bit hash reduced mod $q$ has a small bias (about $2^{-32}$ for P-256). Biased Schnorr/ECDSA nonces leak the key through lattice (hidden-number-problem) attacks given enough signatures. (c) Purely deterministic signing is exposed to fault attacks on the TPD: a fault that changes $h$ but not $k$ gives two signatures with the same $k$.
- **Implication.** (a) wrong cost claim; (b) and (c) can lead to full key recovery. The prototype demonstrates that **one** reused nonce reveals $sk$ (`DEMO: one reused nonce reveals sk`).
- **Fix.** A hedged, message-independent nonce: $k_j = H_n(sk, ctr_j \| \rho_j) \bmod q$, where $H_n$ is HMAC-SHA-512 (512-bit output, so reduction bias is negligible), $ctr_j$ a monotonic counter in the TPD and $\rho_j$ 32 fresh random bytes. If the RNG fails, the counter still makes $k$ unique; if the counter is rolled back, $\rho$ still makes it unique. $(k_j, K_j)$ pairs are precomputed and **deleted after one use**.
- **Changed:** Phase B; cost table.

### F4 · Medium · The TA's $r$ is a signature nonce; reuse or bias reveals the master key

- **Problem.** $d = r + h_i s$ is a Schnorr signature with nonce $r$. v1 says only "pick $r$". If the TA reuses $r$ for two partial keys: $s = (d_1 - d_2)/(h_{i,1} - h_{i,2})$. Vehicles see their own $d$ values, so a coalition of vehicles that receives such pairs recovers $s$. Biased $r$ over many issuances allows a lattice attack. Deriving $r$ deterministically from $(RID, ep)$ alone is also unsafe: a second request for the same epoch with a different $X$ gives the same $r$ and a different $h_i$.
- **Implication.** Loss of $s$ breaks everything: anyone could trace everyone and issue pseudonyms. Demonstrated in the prototype (`DEMO: TA reusing r reveals master key s`).
- **Fix.** $r \leftarrow_\$ \mathbb{Z}_q^*$ from a CSPRNG inside an HSM; the TA refuses a second issuance for the same $(RID, ep)$. If $r$ is derived deterministically, the derivation must include $RID$, $ep$, $X$ and a secret key (RFC 6979 style), so that different $h_i$ always come with different $r$.
- **Changed:** Phase A step 2.

### F5 · Medium · Unlinkability is overclaimed

- **Problem.** README: "Nothing constant is transmitted." In fact $PID_1$, $PID_2$, $X$ and $T_{exp}$ are identical in every beacon of one pseudonym. A per-vehicle $T_{exp}$ is itself a quasi-identifier.
- **Implication.** Requirement 5 holds **only across pseudonyms**. Within one pseudonym period all beacons are linkable, by design (receivers need this to cache keys).
- **Fix.** (a) Restate the property honestly. (b) Replace $T_{exp}$ with a **global epoch index** $ep$ of length $L$ (e.g. 5 min), so all vehicles change pseudonym at the same moment and the expiry field carries no per-vehicle information. Synchronous change also helps against tracking across the change, though location continuity can still link (F13).
- **Changed:** notation, Phases A–C.

### F6 · Medium · Sybil resistance rests only on the TPD

- **Problem.** A vehicle holds a pool of pseudonyms that are valid at the same time; only the TPD "limits" how many are used at once.
- **Implication.** A vehicle with a compromised TPD can appear as many vehicles (fake traffic jams, vote manipulation in cooperative applications).
- **Fix.** **Epoch-bound pseudonyms**: each pseudonym is valid only in its epoch $ep$ (verifiers check $ep \cdot L \le now < (ep+1)L$, with $\Delta t$ grace), and the TA issues **at most one pseudonym per (RID, ep)**. Then at any moment a vehicle owns at most one valid pseudonym (two during the $\Delta t$ grace at an epoch boundary), even with a broken TPD. This is enforced by the TA's issuance policy and the verification rule, not by hardware.
- **Cost:** a vehicle preloads one pseudonym per epoch (288 per day at $L = 5$ min).
- **Changed:** Phases A and C.

### F7 · Medium · Tracing is not verifiable

- **Problem.** The TA outputs an $RID$ and everyone must believe it. A malicious or mistaken TA can name any vehicle.
- **Implication.** Traceability without accountability; combined with F1 it makes framing easy.
- **Fix.** The TA publishes $Z = s \cdot PID_1$ with a Chaum–Pedersen proof that $\log_P P_{pub} = \log_{PID_1} Z$. Anyone (a judge) recomputes $RID = PID_2 \oplus H_1(Z\|PID_1\|ep)$, then checks $regSig$ on $(RID, X, ep)$. The result is a full evidence chain: message → pseudonym → RID → vehicle's own registration of $X$.
- **Changed:** Phase D.

### F8 · Medium · Revocation is underspecified

- **Problem.** (a) The CRL is not authenticated, so an attacker could inject or strip entries. (b) README says tracing needs "no database lookup"; true, but revocation must list the revoked vehicle's other pseudonyms, which requires an issuance database. (c) CRL growth is not bounded.
- **Fix.** The TA keeps issuance records $(RID, ep, PID_1, X, regSig)$ (also needed for F1 and F6). A revoked $RID$ gets no new pseudonyms. A per-epoch CRL lists 8-byte truncated hashes of the revoked vehicles' $PID_1$ for that epoch and is signed with a separate TA key $(v, V)$. Entries expire with their epoch, so the CRL size is (number of revoked vehicles) × 8 B per epoch.
- **Changed:** Phase E; Setup (key $V$).

### F9 · Low · Hash inputs are ambiguous and not domain-separated

- **Problem.** $H_1, H_2, H_3$ are "SHA-256" over plain concatenation. $m$ has variable length, so different field splits can give the same input. The same function is used for different roles.
- **Fix.** Distinct tags (`CLCPPA-H1`, `-H2`, ...), fixed-length encodings (33-byte compressed points, fixed-width integers), length-prefixed $m$. Hashes to $\mathbb{Z}_q$ use SHA-512 reduced mod $q$.

### F10 · Low · No input validation

- **Problem.** Verification does not say to check that received points are on the curve and not the point at infinity, or that $0 < \sigma < q$.
- **Fix.** Decoding a SEC1 compressed point rejects off-curve values. P-256 has cofactor 1, so an on-curve point other than $\mathcal{O}$ is in the right group. Reject $\mathcal{O}$ and out-of-range scalars before any other work.

### F11 · Low · The issuance channel is undefined

- **Problem.** "Authenticated by its long-term credential … encrypted to the vehicle" leaves open how. The request carries $RID$ in clear.
- **Fix.** Issuance runs over mutually authenticated TLS 1.3 (vehicle uses its RA certificate) or at a physical service point, and in bulk (e.g. one day of pseudonyms per session). The response is self-checking ($dP = PID_1 + h_i P_{pub}$), so tampering is detected even without channel integrity. Only confidentiality matters.

### F12 · Doc · Cost and size claims

| v1 claim | Problem | Corrected (details in scheme.md §7) |
|---|---|---|
| Sign: 1 Tm, ≈0 online | false with message-dependent nonce | true after F3: online = 1 hash + 1 mult mod q |
| Verify: 3 Tm | does not use that $PK$ is constant within a pseudonym | 2 Tm with cached $PK$ (first message of a pseudonym: 3 Tm) |
| Batch: $(n+2)$Tm + $n$Ts, "about 55% less" | 55% is vs 3 Tm per message (uncached) | with cached $PK$: $(n+1)$Tm + $n$Ts vs $2n$ Tm; real saving to be **measured** |
| 171 B per beacon | consistent only for a 4-byte timestamp | v2: 175 B with 8-byte timestamp (171 B with 4-byte) |
| 69 B cached mode "plus a short tag" | $K+\sigma+t$ is already 69 B | 77 B with 8-byte $t$ and 4-byte tag (73 B with 4-byte $t$) |
| Timings 0.45 ms etc. | "illustrative", no source | removed; replaced by OpenSSL benchmarks (Phase 3) |
| Pairing schemes "10–15 ms" | no source | removed until a source is found |

### F13 · Doc · Missing limitation: relay (wormhole) and location tracking

A valid fresh beacon can be recorded and re-broadcast elsewhere within $\Delta t$; the signature does not bind it to a place. And beacons carry position and speed, so an observer can link pseudonyms by trajectory. Neither can be solved by the signature scheme; mitigations are plausibility checks on the reported position and silent periods/mix zones. Listed as limitations.

### F14 · Doc · Requirement mapping uses the old list

The README table follows `requirementsProject.md` (7 items). The official PDF has 8 requirements: **Identity anonymity**, **impersonation resistance** and **replay resistance** have no row; "non-repudiation" is not in the official list (kept as an extra). Fixed in scheme.md §8.

---

## 3. Summary

| ID | Severity | Topic | Fixed in v2 by |
|---|---|---|---|
| F1 | High | TA framing | registration signature + separate RA |
| F2 | High | replay within Δt | replay cache |
| F3 | Medium | nonce | hedged counter nonce, HMAC-SHA-512 |
| F4 | Medium | TA nonce $r$ | CSPRNG/HSM, one issuance per (RID, ep) |
| F5 | Medium | unlinkability claim | honest claim + global epochs |
| F6 | Medium | Sybil | epoch-bound pseudonyms |
| F7 | Medium | unverifiable tracing | Chaum–Pedersen proof |
| F8 | Medium | revocation | signed per-epoch CRL, issuance records |
| F9 | Low | hashing | domain separation, fixed encoding |
| F10 | Low | input validation | point/scalar checks |
| F11 | Low | issuance channel | TLS 1.3 / service point, bulk issuance |
| F12 | Doc | costs and sizes | recomputed |
| F13 | Doc | relay, location | stated as limitations |
| F14 | Doc | requirement list | official 8 |

What was **not** changed: the key structure $sk = x + d$, $PK = X + PID_1 + h_i P_{pub}$, the pseudonym construction, the Schnorr signature, batch verification and tracing by $s \cdot PID_1$.
