# CL-CPPA from start to finish: rules first, then real numbers

You already know the pieces (modular arithmetic, discrete log, Diffie–Hellman, ElGamal, Schnorr, Chaum–Pedersen, hashing). This file connects them into one story: **who does what, in what order, and why.**

- **Part A:** the cast and the one idea everything rests on
- **Part B:** the full flow as rules (no numbers)
- **Part C:** the same flow with small numbers you can check by hand
- **Part D:** attack scenarios with numbers (why each rule exists)
- **Part E:** what the final numbers in the analysis mean

---

## Part A: the cast and the one idea

### Who is in the story

| Who | Simple role | Secret it keeps |
|---|---|---|
| **Car** (vehicle) | sends a safety beacon 10 times a second: "I'm here, speed 80, braking" | its own secret `x` and its signing key `sk` |
| **TA** (Trusted Authority) | gives cars pseudonyms (fake names); can unmask a car if it misbehaves | master key `s` |
| **RA** (Registration Authority, e.g. the licensing office) | certifies each car's long-term key once, when the car is registered | its CA key |
| **Receiver** (any other car or roadside unit) | checks each beacon before trusting it | nothing |
| **Judge** | checks that the TA unmasked the right car | nothing |

### The one idea everything rests on: "one-way multiply"

On the elliptic curve there is a starting point `P`. For a secret number `a`, anyone can compute the point `a·P` quickly. But from `a·P` **nobody can get back `a`**. This is the discrete log problem.

So every secret number has a **public twin**:

```
secret  s  →  public  Ppub = s·P
secret  x  →  public  X    = x·P
secret  sk →  public  PK   = sk·P
```

Two rules let us compute with the twins:
- adding secrets = adding public points: `(a + b)·P = a·P + b·P`
- multiplying a secret by a known number: `(c·a)·P = c·(a·P)`

**Every check in the scheme uses these two rules.** If you understand them, you understand verification.

---

## Part B: the full flow as rules

There are 11 steps. For each one: **name → who → what happens → why we need it.**

### Step 0: Setup (TA, once in its life)
- **What:** the TA picks a random master secret `s` and publishes `Ppub = s·P`. Every car gets `Ppub` pre-installed.
- **Why:** `s` is the TA's power. It is used to give partial keys (Step 2) and to unmask cars (Step 8). Publishing `Ppub` lets everyone check the TA's work without learning `s`.

### Step 1: Registration (car + RA, once per car)
- **What:** the car has a normal long-term ECDSA key pair, and the RA certifies it, like an ID card.
- **Why:** later the car signs each pseudonym request with this key (`regSig`). That signature is proof that **the car itself asked** for that pseudonym, which stops the TA from framing a car (Step 9).

### Step 2: Pseudonym issuance (car ↔ TA, once per epoch, epoch = 5 minutes)
1. The car picks a fresh secret `x`, computes `X = x·P`, and sends `(RID, X, ep, regSig)` over a secure channel.
2. The TA checks `regSig`, then checks **"has this RID already got a pseudonym for epoch ep?"** If yes, it refuses. This is the **Sybil cap**.
3. The TA picks a fresh random `r` and builds the pseudonym:
   - `PID1 = r·P` (the public face of the pseudonym)
   - `PID2 = RID XOR H1(r·Ppub, PID1, ep)` (the real identity, encrypted so only the TA can open it)
4. The TA computes `hi = H2(PID1, PID2, X, ep)`. **`X` is inside this hash**, so the TA's work is tied to this car's own public key.
5. The TA computes the **partial key** `d = r + hi·s` and sends `(PID1, PID2, ep, d)` back.
- **Why each part:**
  - Fresh `x`: the TA never learns it, so the TA alone **cannot sign for the car** (certificateless).
  - `PID2` is **hashed ElGamal**: `r·Ppub = r·s·P = s·PID1`, a Diffie–Hellman secret shared between "whoever knows `r`" and "whoever knows `s`". Only the TA has `s` later, so only the TA can unmask.
  - `d = r + hi·s` is a **Schnorr signature by the TA** on the pseudonym: `r` is its nonce, `hi` its challenge, `s` its secret key. It proves the TA approved this pseudonym.
  - `X` inside `hi`: nobody can swap `X` for another key afterwards. This blocks **key replacement** (Part D).
  - One pseudonym per (car, epoch) blocks the **Sybil attack** (one car pretending to be many).

### Step 3: Key assembly (car, right after Step 2)
- **What:** the car checks `d·P = PID1 + hi·Ppub` (is the TA's partial key real?). It then builds
  - signing key `sk = x + d`
  - public key `PK = X + PID1 + hi·Ppub`
- **Why:** `sk` needs **both** halves. The TA knows `d` but not `x`; the car's `x` alone isn't approved by the TA. Anyone can compute `PK` from public things, so **no certificate is needed**. That's the "certificateless" part.
- **Why it matches:** `sk·P = x·P + d·P = X + (PID1 + hi·Ppub) = PK`.

### Step 4: Precompute (car, in idle time)
- **What:** the car makes a nonce `k = HMAC(sk, counter ‖ random)` and `K = k·P`, and stores the pair.
- **Why:** computing `K` is the only expensive part of signing (a curve multiplication), so it is done early. Then signing is almost free (1.3 µs). Making `k` from `sk` + counter + randomness (the **hedged nonce**) means `k` never repeats, even if the random generator is broken. A repeated `k` leaks `sk` (Part D).

### Step 5: Sign and broadcast (car, 10 times a second)
- **What:** for message `m` at time `t`, the car computes `h = H3(m, t, PID, X, K)` and `σ = k + h·sk`. It broadcasts **beacon = (m, PID1, PID2, ep, X, K, σ, t)**.
- **Why:** this is the **Schnorr signature** (Schnorr ZKP + Fiat–Shamir: the hash plays the verifier's challenge). It proves "I know `sk`" without revealing it, and `h` ties the proof to this exact message and time.

### Step 6: Verify (every receiver, every beacon)
The receiver runs four checks in order, cheapest first:
1. **Fresh?** Is `|now − t| ≤ 1 s` and is `ep` the current epoch? *(stops old replays)*
2. **Revoked?** Is `PID1` on the CRL (the signed revocation list)? *(stops banned cars)*
3. **Seen before?** Has `(PID1, K)` been seen already? *(stops instant replays)*
4. **Signature:** compute `hi`, `PK = X + PID1 + hi·Ppub` and `h`, then check

```
σ·P  =?  K + h·PK
```
- **Why it works for an honest car:** `σ·P = (k + h·sk)·P = k·P + h·(sk·P) = K + h·PK` ✓
- **Why a cheater fails:** to make `σ` fit, you need `sk`, which needs both `x` and the TA-approved `d`.

### Step 7: Cached mode (sender + receiver, after first contact)
- **What:** once a receiver has seen one full beacon of a pseudonym, it saves `PK`. Later beacons send a 4-byte **tag** instead of `PID1, PID2, ep, X`. The car sends a full beacon every 10th time for newcomers.
- **Why:** 175 B shrinks to 77 B, and the receiver skips recomputing `PK` (115.7 µs becomes 54.6 µs).

### Step 8: Report and trace (receiver → TA, only when a car lies)
- **What:** a car sends a validly signed false warning ("ice on road"). Signatures can't detect lies, so a witness reports the beacon. The TA computes `Z = s·PID1` (which equals `r·Ppub`), then `RID = PID2 XOR H1(Z, PID1, ep)`.
- **Why:** that is ElGamal decryption with the TA's key. This is the **"conditional"** in conditional privacy: you are anonymous unless you misbehave.

### Step 9: Prove the trace to a judge (TA → judge)
- **What:** the TA gives the judge `Z` plus a **Chaum–Pedersen proof** that "the same `s` links `P→Ppub` and `PID1→Z`". It also gives the car's `regSig` on `(RID, X, ep)`.
- **Why:**
  - Without the proof, a TA could say "it was car 13" and nobody could check. With it, the judge verifies the unmasking **without learning `s`**.
  - `regSig` proves the car itself asked for this pseudonym. A TA that invents a pseudonym for an innocent car can't produce that signature, so it **cannot frame** anyone.

### Step 10: Revocation (TA → roadside units → cars)
- **What:** the TA adds 8 bytes from `PID1` to the **CRL**, signs the list, and roadside units broadcast it. Every car checks the TA's signature on the list, then rejects that pseudonym (check 2 in Step 6).
- **Why:** the list is signed so a fake list can't ban honest cars. It holds only the current epoch's pseudonyms, so it stays small. The TA also refuses that car new pseudonyms.

### Step 11: Epoch change (everyone, every 5 minutes)
- **What:** every car switches to its next pseudonym at the same moment.
- **Why:** inside one epoch, beacons are linkable (same `PID1`). Changing pseudonyms limits tracking to 5 minutes. Everyone switches together so one car changing alone doesn't stand out.

---

## Part C: the same flow with numbers

### The toy world (instead of the real curve)

A real curve uses 256-bit numbers. To do it by hand we use the same math in a tiny group:

| Real scheme (curve) | Toy (by hand) |
|---|---|
| point `P` | number `g = 2` |
| `a·P` (multiply a point) | `2^a mod 23` |
| `A + B` (add points) | `A × B mod 23` |
| secrets mod `q` | secrets mod **11** (because `2^11 mod 23 = 1`) |

So "**`a·P`**" becomes "**`2^a mod 23`**", and "**+ between points**" becomes "**× mod 23**". Secret numbers (`s, x, r, d, sk, k, σ`) are always reduced **mod 11**.

Hashes are SHA-256/512 in reality. Here we **pick the hash outputs by hand** (written "say `H = …`").

Handy table (`2^a mod 23`):

| a | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 2^a mod 23 | 1 | 2 | 4 | 8 | 16 | 9 | 18 | 13 | 3 | 6 | 12 |

### Step 0: Setup
- TA secret: `s = 3`
- `Ppub = 2^3 = 8` → published

### Step 2: Pseudonym issuance
- Car: `x = 6`, `X = 2^6 = 64 mod 23 = 18`. The car sends `RID = 13` (its real ID), `X = 18`, `ep` and `regSig`.
- TA: no pseudonym yet for (13, ep), so it continues. It picks `r = 5`:
  - `PID1 = 2^5 = 32 mod 23 = 9`
  - shared DH value `r·Ppub = 8^5 mod 23`: `8^2 = 64 → 18`, `8^4 = 18^2 = 324 → 2`, `8^5 = 2×8 = 16`. So the value is **16**
  - say `H1(16, 9, ep) = 10` → `PID2 = 13 XOR 10 = 1101 XOR 1010 = 0111 = 7`
  - say `hi = H2(9, 7, 18, ep) = 6`
  - `d = r + hi·s = 5 + 6×3 = 23 mod 11 = 1`
- TA sends back: `PID1 = 9, PID2 = 7, ep, d = 1`

Note what the outside world sees: `PID1 = 9, PID2 = 7`. **Neither reveals 13.**

### Step 3: Key assembly
- Car checks the partial key, `d·P = PID1 + hi·Ppub`:
  - left: `2^1 = 2`
  - right: `9 × 8^6 mod 23`. `8^6 = 16×8 = 128 mod 23 = 13`, and `9 × 13 = 117 mod 23 = 2` ✓ The TA's key is real.
- `sk = x + d = 6 + 1 = 7`
- `PK = X + PID1 + hi·Ppub = 18 × 9 × 13 mod 23 = 18 × 2 = 36 mod 23 = 13`
- Check: `2^sk = 2^7 = 13 = PK` ✓

### Step 4: Precompute
- nonce `k = 9` (in reality from HMAC), `K = 2^9 = 512 mod 23 = 6`

### Step 5: Sign
- say `h = H3(m, t, PID, X, K) = 8`
- `σ = k + h·sk = 9 + 8×7 = 65 mod 11 = 10`
- beacon = `(m, PID1=9, PID2=7, ep, X=18, K=6, σ=10, t)`

### Step 6: Verify
The receiver knows only public values: `Ppub = 8` and the beacon.
1. `t` fresh, `ep` current ✓; `9` not on the CRL ✓; `(9, 6)` not seen ✓
2. recompute `hi = 6`, `PK = 18 × 9 × 8^6 = 13`, `h = 8`
3. left side: `σ·P = 2^10 = 1024 mod 23 = 12`
4. right side: `K + h·PK = 6 × 13^8 mod 23`. `13 = 2^7`, so `13^8 = 2^56` and `56 mod 11 = 1`, giving `2^1 = 2`. Then `6 × 2 = 12`
5. `12 = 12` ✓ **Accepted.**

### Step 8: Trace (car 13 lied)
- TA: `Z = s·PID1 = 9^3 = 729 mod 23 = 16`. This is the **same 16** as `r·Ppub` in Step 2, which is Diffie–Hellman.
- `H1(16, 9, ep) = 10` → `RID = PID2 XOR 10 = 7 XOR 10 = 13` ✓ **Unmasked: car 13.**

### Step 9: Chaum–Pedersen proof for the judge
The TA proves "`log₂(Ppub) = log₉(Z)`" (both equal `s = 3`) without revealing 3:
- TA picks `w = 2`: `A1 = 2^2 = 4`, `A2 = 9^2 = 81 mod 23 = 12`
- say challenge `c = H4(…) = 9`
- response `z = w + c·s = 2 + 9×3 = 29 mod 11 = 7`
- Judge checks:
  - `2^z = A1 × Ppub^c`: `2^7 = 13`, and `4 × 8^9 = 4 × 9 = 36 mod 23 = 13` ✓
  - `PID1^z = A2 × Z^c`: `9^7 mod 23 = 4`, and `12 × 16^9 = 12 × 8 = 96 mod 23 = 4` ✓
- Both hold, so `Z` really is `s·PID1`. The trace is correct, and the judge never saw `s = 3`.

---

## Part D: attack scenarios with numbers

Same toy world: `Ppub = 8`, car 13 with `PID1 = 9, X = 18, sk = 7, PK = 13`.

### Scenario 1: Someone changes the message (modification)
- An attacker changes "speed 80" to "speed 20" and keeps `K = 6, σ = 10`.
- The receiver recomputes the hash with the new message, so `h` changes, say from 8 to **2**.
- right side: `6 × 13^2 = 6 × 169 mod 23 = 6 × 8 = 48 mod 23 = 2`. Left side is still `12`.
- `12 ≠ 2` → **rejected.** **Rule that stops it:** the message is inside `h`.

### Scenario 2: An outsider invents a pseudonym (forgery)
- The attacker makes up `PID1 = 2^2 = 4`, `X = 2^3 = 8`, and the hash gives `hi = 4`.
- `PK = 8 × 4 × Ppub^4 = 8 × 4 × 2 = 64 mod 23 = 18`
- The attacker knows the logs of its own parts (2 and 3), so it signs with `sk = 2 + 3 = 5`: `k = 1, K = 2`, `h = 3`, `σ = 1 + 3×5 = 16 mod 11 = 5`
- Verify: `2^5 = 9`, but `K × PK^3 = 3`. `9 ≠ 3` → **rejected.**
- **Why:** `PK` contains `hi·Ppub = (hi·s)·P`. To sign, you need `hi·s`, which needs `s`. Only the TA has it. **Rule:** `d` is the TA's Schnorr signature on the pseudonym.

### Scenario 3: Replay (send an old beacon again)
- The attacker records the valid beacon `(…, K=6, σ=10, t)` and resends it.
- 1.5 s later: `|now − t| > 1 s` → **rejected** (freshness).
- Within 1 s, to a car that **already heard it**: `(9, 6)` is in the seen-cache → **rejected.**
- Within 1 s, to a car that **missed the original**, e.g. out of range: **accepted.** This is the **relay limitation**. In the simulation, 82% of replays were rejected, and **all** of the 18% that got through were this case. The fix would need location checks (future work).

### Scenario 4: The car's random generator breaks (nonce reuse)
Suppose the car used `k = 9` for two messages (`h = 8` and `h = 4`):
- `σ1 = 9 + 8×7 = 65 mod 11 = 10`
- `σ2 = 9 + 4×7 = 37 mod 11 = 4`
- Attacker: `σ1 − σ2 = (h1 − h2)·sk` → `sk = (10 − 4) / (8 − 4) = 6 / 4 mod 11`
- `1/4 mod 11 = 3` (because `4×3 = 12 = 1`) → `sk = 6×3 = 18 mod 11 = 7`. **Key stolen.**
- **Rule that stops it:** the hedged nonce `k = HMAC(sk, counter ‖ random)`. The counter never repeats, so `k` never repeats.

### Scenario 5: Key replacement
The attacker wants a `PK` whose secret it knows, without the TA's help. It wants `PK = 2^4 = 16` (secret 4).
- **If `X` were NOT in the hash** (the problem in some older schemes): `hi` stays 6, so `PID1 + hi·Ppub = 9 × 13 = 2`. The attacker picks `X' = 16 / 2 = 16 × 12 mod 23 = 8` (12 is the inverse of 2). Then `PK = 8 × 2 = 16`. **It signs with `sk = 4` and never needed `d`.** Broken.
- **In our scheme `X` IS in the hash:** changing `X` to 8 changes `hi`, say to 3. Then `PK = 8 × 9 × 8^3 = 8 × 9 × 6 = 432 mod 23 = 18 ≠ 16`. The trick fails.
- **Rule:** `hi = H2(PID1, PID2, X, ep)` binds `X`.

### Scenario 6: The TA reuses `r` (why `r` must be fresh)
The TA gives car 13 two pseudonyms with the same `r = 5`, one with `hi = 6` and one with `hi = 2`:
- `d1 = 5 + 6×3 = 1`, `d2 = 5 + 2×3 = 11 mod 11 = 0`
- The car computes `s = (d1 − d2) / (6 − 2) = 1/4 = 3`. **The TA's master key leaks.** This is the same algebra as Scenario 4.
- **Rule:** a fresh random `r` for every pseudonym.

### Scenario 7: Sybil (one car, many identities)
- Car 13 asks for a second pseudonym in the same epoch → the TA's table already has (13, ep) → **refused.** The simulation tried 6 times; all were refused.
- The 5% leak in the simulation comes from the 1-second clock tolerance at the epoch boundary. For 1 s, the old and new pseudonyms are both valid: `1 s / 20 s` demo epoch = **5%**. With the real 300 s epoch: `1/300` = **0.3%**.

### Scenario 8: A lying insider (valid key, false message)
- Car 13 signs "ice on road" correctly → **accepted.** No signature scheme can detect a lie.
- A witness reports it → Steps 8, 9 and 10 → the TA traces car 13 (we got 13 above), the judge verifies the proof, and car 13's `PID1` goes on the CRL. In the simulation this happened about 1 s after the lie, 3 out of 3 times.

### Scenario 9: The TA tries to frame an innocent car
- The TA invents a pseudonym, sends lies with it, then "traces" it to car 13.
- The judge asks for car 13's `regSig` on `(13, X, ep)`. That signature needs car 13's RA-certified private key, which the TA doesn't have → **framing exposed.**

### Scenario 10: Tracking a car (privacy)
- Within one epoch, all beacons carry `PID1 = 9`, so they are **linkable** (a known, accepted limit).
- At the next epoch: new `r`, so a new `PID1`, new `X`, new `PID2`. Nothing links them without `s`. You can be followed for at most 5 minutes.

---

## Part E: what the final numbers mean

### Units first
- **µs** = microsecond = one millionth of a second. **ms** = millisecond = 1,000 µs.
- A car sends **10 beacons per second**, so it has 100,000 µs per beacon. Anything in tens of µs is tiny.

### The basic costs (measured on our laptop, i7-13650HX)

| Operation | Time | What it is |
|---|---|---|
| `Tm` fixed base (`a·P`) | **6.2 µs** | multiply the standard point `P` (fast: precomputed tables) |
| `Tm` variable base (`a·Q`) | **36.2 µs** | multiply any other point (`h·PK`, `hi·Ppub`), the expensive one |
| `Ta` point add | 0.7 µs | cheap |
| `Th` hash | 0.4–0.9 µs | cheap |
| ECDSA sign / verify | 20.2 / 55.4 µs | the standard baseline we compare with |

**Rule of thumb:** count the variable-base multiplications. That count decides the time.

### Signing: 1.3 µs online, 12.5 µs precompute
- Precompute (Step 4) = HMAC (2 µs) + `K = k·P` (6.2 µs) + bookkeeping ≈ **12.5 µs**, done in idle time.
- Online (Step 5) = one hash + one multiply and one add mod q ≈ **1.3 µs**. That is about **15× faster than ECDSA signing** (20.2 µs).

### Verifying: 54.6 µs (cached) and 115.7 µs (first beacon)
- Cached: `σ·P` (6.2) + `h·PK` (36.2) + hash and add + decoding the points and checks ≈ **54.6 µs**. That is **the same as ECDSA verify (55.4 µs)**, but ECDSA would also need a certificate check.
- First beacon of a pseudonym: we must also build `PK = X + PID1 + hi·Ppub`. That is one more variable multiplication (36 µs), plus decoding two more points and another hash. In total ≈ **115.7 µs**, paid once per pseudonym per receiver.

### Batch verification: 37.2 µs per beacon (35% faster)
- 100 beacons are checked in one combined equation, each multiplied by a random 80-bit weight `δ`: total **3,715 µs**, or **37.2 µs each** instead of 57.4 µs.
- **Why the weights:** without them, a cheater can send two bad signatures whose errors cancel (+e and −e). With random 80-bit weights, the chance of fooling the check is `1 / 2^80`, which is basically zero.
- **The textbook-is-slower finding:** papers assume an 80-bit multiplication costs about ⅓ of a full one. In OpenSSL it costs the same (37.0 vs 36.2 µs), because constant-time code doesn't get faster for small numbers. So the textbook batch costs **90 µs** per beacon. Only computing everything as **one multi-scalar multiplication** gives the gain.

### Sizes: 175 B, 77 B, 86.8 B average, 150.8 B in the simulation
Each curve point is 33 B (compressed) and each number is 32 B:

| Field | Full beacon | Cached beacon |
|---|---|---|
| PID1 (point) | 33 | – |
| PID2 (encrypted RID) | 32 | – |
| ep (epoch) | 4 | – |
| X (point) | 33 | – |
| tag | – | 4 |
| K (point) | 33 | 33 |
| σ (number) | 32 | 32 |
| t (time) | 8 | 8 |
| **Total** | **175 B** | **77 B** |

- With one full beacon every 10: `(175 + 9×77) / 10 = 86.8 B` average.
- The simulation measured **150.8 B** on average. Cars kept meeting new neighbours, so more full beacons were sent. This is honest, measured data, not the best case.
- **128-bit security:** breaking P-256 takes about 2^128 steps, which is far beyond any computer. The older schemes we compare with used 80-bit parameters (2^80, considered too weak today).

### Other sizes
- **CRL:** `76 + 8n` bytes. With 100 revoked pseudonyms, `76 + 800 = 876 B`. Small enough to broadcast.
- **Tracing evidence for the judge:** `Z, A1, A2, z` = 33 + 33 + 33 + 32 = **131 B** (+64 B regSig).

### Simulation numbers: where they come from
**CPU load = (beacons heard per second) × (time per beacon).**
- **Desktop, 200 cars:** the busiest car used **3.3%** of one core, which is 33 ms of work per second. Working backwards, `33 ms ÷ 54.6 µs ≈ 600` beacons heard per second (about 60 neighbours × 10 beacons/s).
- **Slow car computer (we assumed 30× slower):** `54.6 × 30 ≈ 1.64 ms` per beacon. `600 × 1.64 ms ≈ 980 ms` per second, which is **about 99% busy** (the peak we saw). When a CPU is that full, beacons wait in a queue, so the worst delay grows to **268 ms**.
- **Batch on the slow computer:** peak **~75%** and a worst delay of **170 ms**. The saving is less than 35% because real batches are smaller than 100 (28% saving at 10). When traffic is light, batching *adds* about 4 ms, because it waits to collect a batch. So batch only under load.
- **CRL spread:** the last car got the new revocation list after **16–17 s**. It depends on when cars pass a roadside unit, not on the crypto.

### Attack results (60 honest cars + attackers, 3 runs)
| Attack | Result | Which rule did it |
|---|---|---|
| Forgery (38,801 beacons) | 0 accepted | `d` needs `s` (Scenario 2) |
| Modification (9,839) | 0 accepted | message inside `h` (Scenario 1) |
| Lying insider | 3/3 traced + revoked | Steps 8–10 (Scenario 8) |
| Sybil | 6/6 refused, 5% edge leak | one pseudonym per epoch (Scenario 7) |
| Replay | 82% rejected | freshness + seen-cache; the 18% is the relay limit (Scenario 3) |
| Key replacement | rejected (tests) | `X` inside `hi` (Scenario 5) |

---

## One-page summary to memorise

```
Setup:     Ppub = s·P
Issue:     X = x·P,  PID1 = r·P,  PID2 = RID ⊕ H1(r·Ppub,…),  hi = H2(PID1,PID2,X,ep),  d = r + hi·s
Keys:      sk = x + d,     PK = X + PID1 + hi·Ppub      (sk·P = PK)
Sign:      K = k·P,  h = H3(m,t,…,K),  σ = k + h·sk
Verify:    σ·P  =?  K + h·PK
Trace:     Z = s·PID1 (= r·Ppub),  RID = PID2 ⊕ H1(Z,…)
Prove:     Chaum–Pedersen: same s in  P→Ppub  and  PID1→Z
```

| Course tool | Where it is used |
|---|---|
| Discrete log is hard | nobody gets `s, x, sk` from the public points |
| Schnorr signature (ZKP + Fiat–Shamir) | the beacon signature (`σ`) **and** the partial key (`d`) |
| Diffie–Hellman / hashed ElGamal | hiding `RID` inside `PID2` |
| Chaum–Pedersen ZKP | proving the trace to the judge |
| Hash functions | binding everything (`hi`, `h`), the nonce, and the cached tag |
