# Study Guide: Understanding CL-CPPA from What You Already Know

For the presenters. It assumes you know: hashing, XOR, Diffie–Hellman, digital signatures, and zero-knowledge proofs (the Schnorr protocol). Everything in the scheme is built from those. Read it in order; each part uses the one before.

Reading time: about 90 minutes (Parts 0–9 are the crypto, Part 10 is the simulation you will demo). Each part ends with a **"say it in one sentence"** line: if you can say that sentence and explain it, you understand the part.

---

## Part 0: The problem in plain words

Cars broadcast "beacons" 10 times per second: *"I am at (x, y), speed 60, braking"*. Other cars use them to avoid crashes. We need:

- **Trust:** a beacon really comes from a registered car and was not changed (otherwise an attacker fakes an emergency brake).
- **Privacy:** nobody can tell *which* car sent it (otherwise anyone with a radio can track you all day).
- **Accountability:** if a car lies on purpose, the authority can find out who it was.

Trust + privacy + accountability at the same time is called **conditional privacy**: you are anonymous *unless* you misbehave.

> **Say it in one sentence:** cars must sign their messages so others can trust them, but without revealing who they are, except to the authority when a car misbehaves.

---

## Part 1: Elliptic curves, only what you need

- There is a group of points with a special point $P$ (the generator) and a big prime $q$ (the group size).
- **Scalar multiplication:** $xP$ means $P + P + \dots + P$ ($x$ times). It is fast to compute.
- **ECDLP (the hard problem):** given $X = xP$, finding $x$ is practically impossible. So $x$ is a **private key** and $X$ is the **public key**.
- **CDH (Diffie–Hellman problem):** given $aP$ and $bP$, computing $abP$ is practically impossible without knowing $a$ or $b$. Your Diffie–Hellman knowledge applies directly.
- Points can be added, and multiplication distributes: $(a+b)P = aP + bP$. **Every check in our scheme is this rule.**
- We use the standard curve **P-256** (128-bit security), the same curve as in TLS and in the vehicle standard IEEE 1609.2.

> **Say it in one sentence:** multiplying a point is easy, undoing it is impossible, and $(a+b)P = aP + bP$.

---

## Part 2: Schnorr: from a ZKP to a signature (you already know this)

**Schnorr identification (a ZKP).** The prover knows $x$ with $X = xP$:
1. Prover picks a random $k$ and sends the **commitment** $K = kP$.
2. Verifier sends a random **challenge** $c$.
3. Prover sends the **response** $z = k + c\,x$.
4. Verifier checks $zP \stackrel{?}{=} K + c\,X$. This holds because $zP = kP + c\,xP$.

**Fiat–Shamir.** Replace the verifier's random challenge with a hash: $c = H(\text{message}, K, \dots)$. Now the prover can do it alone, and the message is bound inside the challenge: **this is a signature.**

**Our beacon signature is exactly this:**

| Schnorr ZKP | Our beacon |
|---|---|
| commitment $K = kP$ | $K = kP$ |
| challenge $c$ | $h = H_3(m, PID, X, K, t)$ |
| response $z = k + c\,x$ | $\sigma = k + h\cdot sk$ |
| check $zP = K + cX$ | check $\sigma P = K + h\cdot PK$ |

Why it gives the security requirements:
- **Authentication:** only someone who knows $sk$ can produce $\sigma$ (that is what a proof of knowledge means).
- **Integrity / modification:** $m$ and $t$ are inside the hash $h$, so changing one bit changes $h$ and the check fails.

**Why a nonce must never be reused** (the professor may ask). If the same $k$ signs two messages: $\sigma_1 = k + h_1 sk$ and $\sigma_2 = k + h_2 sk$. Subtract: $\sigma_1 - \sigma_2 = (h_1 - h_2)\,sk$, so $sk = (\sigma_1 - \sigma_2)/(h_1 - h_2)$. Key gone. (This is how the Sony PS3 key was extracted, with ECDSA.) Our test suite shows this attack working (`DEMO` line).

> **Say it in one sentence:** our signature is a Schnorr zero-knowledge proof made non-interactive with a hash, so only the key holder can produce it and any change to the message breaks it.

---

## Part 3: Hiding the identity = hashed ElGamal encryption to the TA

The TA has a master key $s$ and public key $P_{pub} = sP$. To hide the car's real identity $RID$, the TA picks a random $r$ and makes:

$$PID_1 = rP, \qquad PID_2 = RID \oplus H_1(r\cdot P_{pub}, \dots)$$

This is **Diffie–Hellman / ElGamal encryption** of $RID$ to the TA's own public key:
- The shared secret is $r \cdot P_{pub} = r\,s\,P$.
- The TA can recompute it as $s \cdot PID_1 = s\,r\,P$, the same value. It hashes it and XORs to get $RID$ back: **this is tracing.**
- Anyone else sees only $rP$ and $sP$, and computing $rsP$ is the **CDH problem**. So $RID$ stays hidden: **anonymity and privacy.**
- A fresh $r$ for each pseudonym means two pseudonyms look completely unrelated: **unlinkability** (across pseudonyms).

> **Say it in one sentence:** the pseudonym is the car's identity encrypted to the TA with Diffie–Hellman, so only the TA can open it.

---

## Part 4: The key: why it is "certificateless"

The problem with normal signatures: receivers need a **certificate** to trust a public key (big, has to be managed). With **identity-based** schemes the authority creates your whole private key, so it can sign as you (**key escrow**).

Certificateless means **the private key has two halves**:
- **The car's half:** a secret $x$ only the car knows, with $X = xP$.
- **The TA's half:** a **partial key** $d = r + h_i\,s$, where $h_i = H_2(PID_1, PID_2, X, ep)$.

Look at $d$: it is a **Schnorr signature by the TA** (commitment $PID_1 = rP$, challenge $h_i$, response $d$). The car checks it with the Schnorr check:
$$dP \stackrel{?}{=} PID_1 + h_i\,P_{pub}$$

Full signing key: $sk = x + d$. Public key: $PK = X + PID_1 + h_i P_{pub}$. Check: $sk\cdot P = xP + dP = X + PID_1 + h_i P_{pub}$. ✔

Why this is strong:
- **The TA cannot sign as the car:** it knows $d$ but not $x$.
- **The car cannot make its own pseudonyms:** making a valid $d$ needs $s$.
- **No certificate:** the receiver computes $PK$ from public values. If $X$ or the pseudonym were fake, $PK$ would be wrong and every signature would fail. The key is "implicitly certified".
- **$X$ is inside the hash $h_i$.** If an attacker swaps $X$ for their own key, $h_i$ changes and the old $d$ no longer fits. This blocks the **public-key replacement attack**, which broke several published schemes.

> **Say it in one sentence:** the signing key is the car's secret plus the TA's partial key, so neither can sign alone and no certificate is needed.

---

## Part 5: Our five improvements (the "contribution" story)

The audit of the first version found 14 problems; fixing them produced these features. These are what make the project original:

1. **Anti-framing (registration signature).** In v1 a malicious TA could invent a new key $X'$ in your name and sign with it. Fix: the car signs "I registered $X$" with its long-term key from a separate Registration Authority. In a dispute the TA must show that signature, and for a fake $X'$ it cannot.
2. **Verifiable tracing (a ZKP!).** When the TA reveals "this was car RID", it also gives a **Chaum–Pedersen proof**: a zero-knowledge proof that $\log_P P_{pub} = \log_{PID_1} Z$, i.e. it really used its key $s$, without revealing $s$. A judge checks it. The TA cannot blame the wrong car.
3. **Epoch-bound pseudonyms (anti-Sybil).** Time is divided into 5-minute epochs. Each pseudonym works only in its own epoch, and the TA gives each car only one per epoch. So a car can never act as 10 fake cars, even if it hacks its own hardware. Bonus: all cars change pseudonym at the same moment, which makes tracking harder.
4. **Precomputed nonces.** $K = kP$ is computed in advance, so signing online takes **1.3 µs** (one hash and one multiplication). The nonce is made from a counter plus fresh randomness, so it never repeats even if one of the two fails.
5. **Replay cache.** Receivers remember $(PID_1, K)$ for the last second, so a copied beacon is rejected even inside the timestamp window.

> **Say it in one sentence:** our version stops the authority from framing cars or lying about traces, stops one car from posing as many, and signs in about a microsecond.

---

## Part 6: Verification and batch verification

A receiver does, in order:
1. **Cheap checks** (0.1 µs): timestamp fresh? right epoch? not on the revocation list? not a replay? Most junk is dropped here, which is the **DoS** defence.
2. **The Schnorr check** $\sigma P = K + h\cdot PK$ (54.6 µs). $PK$ is computed once per pseudonym and cached.

**Batch verification:** with 100 beacons, add all the checks together into one equation. Each check is multiplied by a random number $\delta_j$ first, otherwise an attacker could send two wrong signatures whose errors cancel out (our tests show the random weights catch this). Measured: 35% faster when done as one multi-scalar multiplication.

**Our honest finding:** textbook papers assume multiplying by a small 80-bit number is about 3× cheaper. In OpenSSL it costs the same as a full multiplication, so the textbook batch method is actually **slower**. We measured it and say so in the report.

### What is inside a beacon

| Field | Bytes | What it is |
|---|---|---|
| $PID_1$ | 33 | $rP$, first half of the pseudonym (a random-looking point) |
| $PID_2$ | 32 | $RID$ XOR a mask: the identity, encrypted to the TA |
| $ep$ | 4 | which 5-minute epoch this pseudonym belongs to |
| $X$ | 33 | the car's own public half, $xP$ |
| $K$ | 33 | the Schnorr commitment $kP$ |
| $\sigma$ | 32 | the Schnorr response $k + h\cdot sk$ |
| $t$ | 8 | timestamp in microseconds |
| **total** | **175** | plus the message $m$ (position, speed, …) |

**Cached mode (77 B):** once a receiver has seen one full beacon, the sender replaces $PID_1, PID_2, ep, X$ (102 B) by a 4-byte **tag** (a hash of them). Every 10th beacon is full again, so newcomers can catch up. Average: 86.8 B.

### Revocation: how a bad car is cut off

1. Someone reports a beacon (e.g. a false "ice on road").
2. The TA traces it to $RID$ (Part 3) and a judge checks the proof (Part 5, point 2).
3. The TA looks up that car's pseudonyms for the **current and future epochs** in its records, and puts an 8-byte hash of each $PID_1$ into a **CRL** (revocation list) for that epoch.
4. The TA **signs** the CRL (ECDSA). RSUs broadcast it. A hacked RSU can hold it back, but cannot fake one.
5. Receivers check the CRL in the cheap checks, so the bad car's beacons are now rejected.

The CRL contains hashes of pseudonyms, **not** the real identity, so revocation does not tell the public who was revoked. It stays small because the TA never issues the car new pseudonyms, and each CRL only covers one epoch.

> **Say it in one sentence:** the TA traces the car, then publishes signed hashes of its remaining pseudonyms, and receivers drop anything on that list.

---

## Part 7: Requirements → mechanism (memorise this table)

| # | Requirement | Mechanism | Hard problem / reason |
|---|---|---|---|
| 1 | Message authentication | Schnorr signature with $sk = x + d$ | ECDLP |
| 2 | Privacy preservation | $RID$ only inside $PID_2$, encrypted | CDH |
| 3 | Traceability | TA computes $s\cdot PID_1$ → $RID$, plus ZKP proof | only the TA has $s$ |
| 4 | Identity anonymity | same as 2: unmasking needs $rsP$ | CDH |
| 5 | Unlinkability | fresh $r$, $x$ per pseudonym; epochs change together | **partial**: within one epoch beacons are linkable |
| 6 | Impersonation resistance | need $sk$; fake pseudonym needs $s$; framing needs regSig | ECDLP |
| 7 | Modification resistance | all fields inside hash $h$ | hash collision resistance |
| 8 | Replay resistance | timestamp + epoch + replay cache | — |

## Part 8: Honest limitations (say them before the professor does)

- The **TA can trace everyone**. That is what "conditional" privacy means; it must be trusted for privacy.
- If the **TA and the RA collude**, they can frame a car.
- **Within one epoch**, all beacons from a car share the same pseudonym, so they can be linked for those 5 minutes.
- **Location tracking:** beacons contain positions, so a car can be followed physically across pseudonym changes. No signature scheme can fix that.
- **Relay attack:** a fresh beacon can be re-broadcast somewhere else within 1 second.
- The security analysis is **informal**, not a formal proof.
- Timings are on a laptop CPU; a car's computer is slower.
- **Epoch boundary grace:** receivers accept a pseudonym 1 s early (clock tolerance), so a car briefly has 2 valid pseudonyms. The simulation measured this (Part 10).
- **Revocation delay:** until the CRL reaches a receiver, the bad car's beacons are still accepted. Cars far from an RSU get it late.
- **A valid car can lie:** a correctly signed false warning is accepted. Cryptography gives *accountability* (trace + revoke), not truth.
- **Cached beacons can be dropped:** if a receiver missed the full beacon, it cannot verify the short ones until the next full one (about 3.5% of beacons in the simulation).

---

## Part 9: Likely professor questions, with answers

**Q1. Why elliptic curves and not RSA?** The same security with much smaller keys and signatures: 256-bit ECC ≈ 3072-bit RSA. A beacon has to be small and fast.

**Q2. Why no pairings?** Pairing operations are much slower than elliptic-curve multiplications and need special curves. We get everything with plain ECC.

**Q3. What does "certificateless" mean?** The private key = the user's secret + the authority's partial key. No certificates, and the authority alone cannot sign for you.

**Q4. Can the TA sign as a vehicle?** Not with the vehicle's pseudonym: it lacks $x$. It could invent a new pseudonym with its own key, but it cannot show the vehicle's registration signature, so a judge rejects it.

**Q5. How does tracing work?** $s\cdot PID_1 = r\cdot P_{pub}$ (Diffie–Hellman), hash it, XOR with $PID_2$ → $RID$. The TA adds a Chaum–Pedersen ZKP so the result can be checked.

**Q6. Why can't an attacker find the identity?** They would need $r\,s\,P$ from $rP$ and $sP$: that is the CDH problem.

**Q7. What if two vehicles collude?** Their partial keys give $n$ equations $d_j = r_j + h_j s$ with $n+1$ unknowns ($r_1..r_n$ and $s$). They cannot solve for $s$ as long as the TA uses fresh random $r$ (our demo shows what happens if it does not).

**Q8. What stops replay?** Timestamp (1 s window), epoch check, and a cache of recently seen $(PID_1, K)$.

**Q9. What stops a Sybil attack?** One pseudonym per car per epoch, enforced by the TA when issuing and by receivers checking the epoch.

**Q10. Why is batch verification secure?** Random weights $\delta_j$: an invalid signature passes only with probability about $2^{-80}$.

**Q11. What is your contribution compared to existing schemes?** Anti-framing via registration signatures, verifiable tracing via a ZKP, epoch-bound pseudonyms against Sybil attacks, precomputed hedged nonces, and real measurements that show where textbook cost assumptions fail.

**Q12. How big is a message?** 175 bytes of security data on the first beacon of a pseudonym, then 77 bytes (cached mode).

**Q13. How fast is it?** Signing 1.3 µs online, verification 54.6 µs, about the same as one ECDSA verification, measured with OpenSSL on P-256.

**Q14. Is it proven secure?** Informally, by reduction to ECDLP and CDH in the random oracle model. A full formal proof is future work. Our test suite demonstrates every listed attack failing.

**Q15. What happens if a car's hardware is hacked?** Its current keys leak, but it still cannot get more than one pseudonym per epoch or make pseudonyms itself. It can be traced and revoked.

**Q16. Your simulation accepted 18% of replays. Isn't that a failure?** It is the relay limitation we state. Only cars that never received the original accept it, and only within 1 s. Fixing it needs location checks (distance bounding), which no signature can provide.

**Q17. Why did 5% of Sybil beacons get through?** The 1 s clock tolerance at epoch boundaries, 1 s out of a 20 s demo epoch. With real 5-minute epochs it is 0.3%, and never more than 2 pseudonyms at once.

**Q18. Why not use Veins/SUMO?** Time and setup risk. Our model has the parts that matter for security (real crypto, range, loss, CPU queue). Collisions and realistic traffic are future work.

**Q19. Is the simulation using real cryptography or just delays?** Real: every beacon is signed and verified with our OpenSSL code. Only the *time* a verification takes is taken from our benchmarks, so the results do not depend on how fast the simulation computer is.

**Q20. Can the revocation list reveal who was revoked?** No, it only has 8-byte hashes of pseudonyms. The real identity stays with the TA and the judge.

---

## Part 10: The OMNeT++ simulation (the live demo)

**What it is.** OMNeT++ is a network simulator. We built a road with cars, roadside units (RSUs) and the TA, and every car **really signs and verifies** with our C++ code. The simulator adds the radio (300 m range, some packets lost) and time (each verification takes its measured 54.6 µs of CPU). It tests the scheme *in a network*, not just one function at a time.

**The actors** (blue = honest, red = attacker):

| Attacker | What it tries | What stops it | Result (3 runs, 60 cars) |
|---|---|---|---|
| forger | makes its own pseudonym without the TA | Schnorr check fails: no valid $d$ without $s$ | **0** of 38,801 accepted |
| modifier | copies a beacon, changes "none" to "BRAKE!" | replay cache, then the signature check | **0** of 9,839 accepted |
| replayer | re-sends copied beacons 0.1–2 s later | replay cache + 1 s timestamp window | 82% rejected, **18% accepted** |
| sybil | uses next epoch's pseudonym too, asks TA for a 2nd one | TA refuses; receivers check the epoch | TA refused 6/6; **5% accepted** |
| misbehaving | validly signed false "ice on road" at t = 15 s | nothing cryptographic; it is **reported** | traced 3/3, judge accepted 3/3, revoked |

**Explain the two non-zero numbers (the professor will ask):**
- **Replays 18%:** a receiver rejects a replay only if it saw the original (cache) or it is over 1 s old. Cars that never got the original (out of range, or the radio lost it) accept a replay that is under 1 s old. This is the known **relay limitation**: the signature says *who* and *when*, not *where*.
- **Sybil 5%:** the 1 s grace at each epoch boundary. The demo uses 20 s epochs, so 1 s / 20 s = **5%**. With the real 5-minute epochs it is 1/300 ≈ **0.3%**. Outside that 1 s, 100% are rejected.

**Revocation in the network:** the false warning was reported at about 15 s, the signed CRL went out 1 s later, more than half the cars had it immediately, and the last car got it about 16 s later (it was far from every RSU). 7% of the revoked car's beacons were accepted in that window.

**Load results:**
- On a laptop CPU, verifying everything costs at most **3.3%** of one core, even with 200 cars.
- If the car's computer is **30× slower** (our assumption, not measured), 200 cars push it to 88% average load. There, **batch verification** helps: the worst delay drops from 268 ms to 170 ms.
- Batching costs about 4 ms extra delay (it waits to collect a batch), so it only pays off when the CPU is busy.

**What it does NOT model (say it):** radio collisions between cars, realistic traffic (cars drive straight at constant speed), real car hardware.

**Running the demo:** `cd simulation && OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh demo`, then press **Run**. Point out: red attackers, bubbles like "rejected forged: bad signature", at about 15–16 s "TRACED + REVOKED" over the insider and "new CRL" at the RSUs, and pseudonyms changing at 20 s and 40 s. Backup if the GUI fails: `./build/test_cppa`.

> **Say it in one sentence:** in a simulated road with real cryptography, forged and modified beacons were never accepted, the cheater was traced and revoked, and the only gaps are the ones we already list as limitations.

---

## Self-check before presenting

Each of you should be able to answer these without notes:

- [ ] What does $\sigma P = K + h\cdot PK$ check, and why can only the key owner pass it?
- [ ] Why can neither the TA nor the car sign alone? (two halves of the key)
- [ ] How does the TA find $RID$ from $PID_1, PID_2$, and why can nobody else?
- [ ] What is the Chaum–Pedersen proof for?
- [ ] Three things that stop replay, and the one case that still gets through.
- [ ] Why is one pseudonym per epoch an anti-Sybil defence? Why 5% in the demo?
- [ ] What happens to a car that lies, step by step until its beacons are rejected?
- [ ] Why reusing a nonce leaks the key.
- [ ] 175 B vs 77 B: what is left out in cached mode?
- [ ] Three honest limitations.

---

## Glossary

| Term | Meaning |
|---|---|
| TA | Trusted Authority: issues pseudonyms, traces, revokes |
| RA | Registration Authority: certifies each car's long-term key (e.g. vehicle registration office) |
| OBU / TPD | On-board unit / tamper-proof device in the car that holds the keys |
| RSU | Roadside unit: relays revocation lists, verifies beacons |
| RID | real identity of the car |
| PID | pseudonym $(PID_1, PID_2, ep)$ |
| epoch $ep$ | a 5-minute time slot; a pseudonym is valid in one epoch |
| CRL | certificate revocation list: here, a list of revoked pseudonyms |
| nonce | the one-time random $k$ in a signature |
| ROM | random oracle model: we treat hashes as perfectly random functions |
| Type I / Type II adversary | the two attackers in certificateless schemes: one who can replace public keys but does not know $s$, and a malicious TA who knows $s$ but cannot replace keys |
