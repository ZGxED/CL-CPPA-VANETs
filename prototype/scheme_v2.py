"""CL-CPPA v2: executable specification and correctness checks.

PURPOSE: check that every equation in docs/scheme.md is consistent, and
demonstrate the attacks listed in docs/audit.md. It is NOT for timing:
the elliptic-curve arithmetic is plain Python. Benchmarks use OpenSSL (Phase 3).

Run:  python3 -I prototype/scheme_v2.py
"""
import hashlib
import hmac
import secrets

# ---------------------------------------------------------------- P-256 ----
p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
a = p - 3
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
q = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
O = None  # point at infinity


def on_curve(Pt):
    return Pt is not O and (Pt[1] ** 2 - (Pt[0] ** 3 + a * Pt[0] + b)) % p == 0


def add(A, B):
    if A is O:
        return B
    if B is O:
        return A
    if A[0] == B[0] and (A[1] + B[1]) % p == 0:
        return O
    if A == B:
        l = (3 * A[0] * A[0] + a) * pow(2 * A[1], -1, p) % p
    else:
        l = (B[1] - A[1]) * pow(B[0] - A[0], -1, p) % p
    x = (l * l - A[0] - B[0]) % p
    return (x, (l * (A[0] - x) - A[1]) % p)


def mul(k, A):
    R = O
    k %= q
    while k:
        if k & 1:
            R = add(R, A)
        A = add(A, A)
        k >>= 1
    return R


def neg(A):
    return O if A is O else (A[0], (-A[1]) % p)


def enc_point(A):  # SEC1 compressed, 33 bytes
    return bytes([2 + (A[1] & 1)]) + A[0].to_bytes(32, "big")


def enc_int(x, n):
    return x.to_bytes(n, "big")


def enc_bytes(m):  # length-prefixed, so concatenation is unambiguous
    return len(m).to_bytes(4, "big") + m


# ------------------------------------------------------------- hashes ----
def _H(tag, *parts):
    return hashlib.sha256(b"CLCPPA-" + tag + b"".join(parts)).digest()


def H1(Z, PID1, ep):  # mask for RID, 32 bytes
    return _H(b"H1", enc_point(Z), enc_point(PID1), enc_int(ep, 4))


def Hq(tag, *parts):  # 512-bit output reduced mod q: bias < 2^-256
    d = hashlib.sha512(b"CLCPPA-" + tag + b"".join(parts)).digest()
    return int.from_bytes(d, "big") % q or 1


def H2(PID1, PID2, X, ep):
    return Hq(b"H2", enc_point(PID1), PID2, enc_point(X), enc_int(ep, 4))


def H3(m, PID1, PID2, ep, X, K, t):
    return Hq(b"H3", enc_bytes(m), enc_point(PID1), PID2, enc_int(ep, 4),
              enc_point(X), enc_point(K), enc_int(t, 8))


def H4(*pts):
    return Hq(b"H4", *[enc_point(Pt) for Pt in pts])


def Htag(PID1, PID2, X, ep):  # 4-byte pseudonym tag for cached mode
    return _H(b"TAG", enc_point(PID1), PID2, enc_point(X), enc_int(ep, 4))[:4]


def Hn(sk, ctr, rho):  # hedged, message-independent nonce
    d = hmac.new(enc_int(sk, 32), b"CLCPPA-NONCE" + enc_int(ctr, 8) + rho,
                 hashlib.sha512).digest()
    return int.from_bytes(d, "big") % q or 1


def rand_scalar():
    return secrets.randbelow(q - 1) + 1


def xor(x, y):
    return bytes(i ^ j for i, j in zip(x, y))


# The vehicle's long-term signature (regSig) is plain Schnorr here for brevity;
# in the real system it is ECDSA under a certificate from the RA.
def lt_sign(lsk, msg):
    w = rand_scalar()
    W = mul(w, P)
    c = Hq(b"LT", enc_point(W), msg)
    return (W, (w + c * lsk) % q)


def lt_verify(LPK, msg, sig):
    W, z = sig
    return mul(z, P) == add(W, mul(Hq(b"LT", enc_point(W), msg), LPK))


# ----------------------------------------------------------------- TA ----
class TA:
    def __init__(self):
        self.s = rand_scalar()
        self.Ppub = mul(self.s, P)
        self.records = {}  # (RID, ep) -> (PID1, X, regSig, LPK)
        self.revoked = set()

    def issue(self, RID, X, ep, regSig, LPK, r=None):
        assert on_curve(X)
        assert lt_verify(LPK, b"REG" + RID + enc_point(X) + enc_int(ep, 4), regSig)
        assert RID not in self.revoked
        if r is None:  # r is only passed in by the r-reuse attack demo
            assert (RID, ep) not in self.records, "one pseudonym per (RID, epoch)"
            r = rand_scalar()
        PID1 = mul(r, P)
        PID2 = xor(RID, H1(mul(r, self.Ppub), PID1, ep))
        hi = H2(PID1, PID2, X, ep)
        d = (r + hi * self.s) % q
        self.records[(RID, ep)] = (PID1, X, regSig, LPK)
        return PID1, PID2, ep, d

    def trace(self, M):
        """Returns RID, Z and a Chaum-Pedersen proof that Z = s*PID1."""
        PID1, PID2, ep = M["PID1"], M["PID2"], M["ep"]
        Z = mul(self.s, PID1)
        RID = xor(PID2, H1(Z, PID1, ep))
        w = rand_scalar()
        A1, A2 = mul(w, P), mul(w, PID1)
        c = H4(P, self.Ppub, PID1, Z, A1, A2)
        return RID, Z, (A1, A2, (w + c * self.s) % q)

    def revoke(self, RID):
        self.revoked.add(RID)
        return {self.records[k][0] for k in self.records if k[0] == RID}


def judge_trace(Ppub, M, RID, Z, proof, regSig, LPK):
    """Anyone can check the TA's tracing claim and the vehicle's registration."""
    A1, A2, z = proof
    c = H4(P, Ppub, M["PID1"], Z, A1, A2)
    dleq = (mul(z, P) == add(A1, mul(c, Ppub)) and
            mul(z, M["PID1"]) == add(A2, mul(c, Z)))
    rid_ok = xor(M["PID2"], H1(Z, M["PID1"], M["ep"])) == RID
    reg_ok = lt_verify(LPK, b"REG" + RID + enc_point(M["X"]) + enc_int(M["ep"], 4), regSig)
    return dleq and rid_ok and reg_ok


# ------------------------------------------------------------ Vehicle ----
class Vehicle:
    def __init__(self, RID, ta_Ppub):
        self.RID = RID
        self.Ppub = ta_Ppub
        self.lsk = rand_scalar()  # long-term key, certified by the RA
        self.LPK = mul(self.lsk, P)
        self.ctr = 0
        self.pseudonyms = {}

    def request(self, ep):
        x = rand_scalar()
        X = mul(x, P)
        sig = lt_sign(self.lsk, b"REG" + self.RID + enc_point(X) + enc_int(ep, 4))
        return x, X, sig

    def install(self, x, X, PID1, PID2, ep, d):
        hi = H2(PID1, PID2, X, ep)
        assert mul(d, P) == add(PID1, mul(hi, self.Ppub)), "bad partial key"
        sk = (x + d) % q
        self.pseudonyms[ep] = dict(PID1=PID1, PID2=PID2, ep=ep, X=X, sk=sk, pool=[])

    def precompute(self, ep, n):
        ps = self.pseudonyms[ep]
        for _ in range(n):
            k = Hn(ps["sk"], self.ctr, secrets.token_bytes(32))
            self.ctr += 1
            ps["pool"].append((k, mul(k, P)))

    def sign(self, ep, m, t):
        ps = self.pseudonyms[ep]
        k, K = ps["pool"].pop()  # each (k, K) is used exactly once
        h = H3(m, ps["PID1"], ps["PID2"], ep, ps["X"], K, t)
        sigma = (k + h * ps["sk"]) % q
        return dict(m=m, PID1=ps["PID1"], PID2=ps["PID2"], ep=ep, X=ps["X"],
                    K=K, sigma=sigma, t=t)


# ----------------------------------------------------------- Verifier ----
class Verifier:
    def __init__(self, Ppub, epoch_len=300, dt=2):
        self.Ppub, self.L, self.dt = Ppub, epoch_len, dt
        self.crl, self.pk_cache, self.seen = set(), {}, set()

    def pk(self, M):
        tag = Htag(M["PID1"], M["PID2"], M["X"], M["ep"])
        if tag not in self.pk_cache:
            hi = H2(M["PID1"], M["PID2"], M["X"], M["ep"])
            self.pk_cache[tag] = add(add(M["X"], M["PID1"]), mul(hi, self.Ppub))
        return self.pk_cache[tag]

    def cheap_checks(self, M, now):
        if not all(on_curve(M[f]) for f in ("PID1", "X", "K")):
            return "bad point"
        if not 0 < M["sigma"] < q:
            return "bad scalar"
        if abs(now - M["t"]) > self.dt:
            return "stale"
        if not M["ep"] * self.L - self.dt <= now < (M["ep"] + 1) * self.L + self.dt:
            return "wrong epoch"
        if enc_point(M["PID1"]) in self.crl:
            return "revoked"
        if (enc_point(M["PID1"]), enc_point(M["K"])) in self.seen:
            return "replay"
        return None

    def verify(self, M, now):
        err = self.cheap_checks(M, now)
        if err:
            return err
        h = H3(M["m"], M["PID1"], M["PID2"], M["ep"], M["X"], M["K"], M["t"])
        if mul(M["sigma"], P) != add(M["K"], mul(h, self.pk(M))):
            return "bad signature"
        self.seen.add((enc_point(M["PID1"]), enc_point(M["K"])))
        return "ok"

    def batch_verify(self, Ms, now):
        if any(self.cheap_checks(M, now) for M in Ms):
            return False
        lhs, rhs = 0, O
        for M in Ms:
            delta = secrets.randbits(80) | 1
            h = H3(M["m"], M["PID1"], M["PID2"], M["ep"], M["X"], M["K"], M["t"])
            lhs += delta * M["sigma"]
            rhs = add(rhs, add(mul(delta, M["K"]), mul(delta * h, self.pk(M))))
        return mul(lhs, P) == rhs


# -------------------------------------------------------------- checks ----
def main():
    L = 300
    ta = TA()
    ver = Verifier(ta.Ppub, epoch_len=L)
    RID = b"VIN-1HGCM82633A004352".ljust(32, b"\0")
    v = Vehicle(RID, ta.Ppub)
    ep = 5_000_000
    now = ep * L + 10
    x, X, sig = v.request(ep)
    v.install(x, X, *ta.issue(RID, X, ep, sig, v.LPK))
    v.precompute(ep, 20)
    results = []

    def check(name, cond):
        results.append(cond)
        print(("PASS " if cond else "FAIL ") + name)

    M = v.sign(ep, b"pos=30.04,31.23;v=14", now)
    check("single verify accepts a valid beacon", ver.verify(M, now) == "ok")
    check("replay of the same beacon inside dt is rejected", ver.verify(M, now) == "replay")
    for f, val in [("m", b"brake!"), ("t", now + 1), ("sigma", (M["sigma"] + 1) % q),
                   ("K", mul(7, P)), ("X", mul(7, P)), ("PID2", bytes(32))]:
        M2 = dict(M, **{f: val})
        check(f"modified field {f!r} is rejected", Verifier(ta.Ppub, L).verify(M2, now) != "ok")
    check("stale timestamp is rejected", Verifier(ta.Ppub, L).verify(M, now + 10) == "stale")
    check("pseudonym outside its epoch is rejected",
          Verifier(ta.Ppub, L).verify(dict(M, t=(ep + 3) * L), (ep + 3) * L) == "wrong epoch")

    # Type I: attacker picks PID1, PID2, X with known logs, never talks to the TA.
    a_, b_ = rand_scalar(), rand_scalar()
    fake = dict(PID1=mul(a_, P), PID2=secrets.token_bytes(32), ep=ep, X=mul(b_, P))
    k = rand_scalar()
    K = mul(k, P)
    h = H3(b"fake", fake["PID1"], fake["PID2"], ep, fake["X"], K, now)
    forged = dict(fake, m=b"fake", K=K, sigma=(k + h * (a_ + b_)) % q, t=now)
    check("self-made pseudonym without the TA is rejected",
          Verifier(ta.Ppub, L).verify(forged, now) == "bad signature")

    # Batch verification
    fleet = []
    for i in range(6):
        w = Vehicle(b"VEH-%02d" % i + bytes(26), ta.Ppub)
        xi, Xi, si = w.request(ep)
        w.install(xi, Xi, *ta.issue(w.RID, Xi, ep, si, w.LPK))
        w.precompute(ep, 2)
        fleet.append(w.sign(ep, b"beacon %d" % i, now))
    check("batch verify accepts 6 valid beacons", Verifier(ta.Ppub, L).batch_verify(fleet, now))
    bad = fleet[:-1] + [dict(fleet[-1], sigma=(fleet[-1]["sigma"] + 1) % q)]
    check("batch verify rejects a batch with one forged beacon",
          not Verifier(ta.Ppub, L).batch_verify(bad, now))

    # Tracing + evidence chain
    RIDt, Z, proof = ta.trace(M)
    rec = ta.records[(RID, ep)]
    check("TA recovers the real identity", RIDt == RID)
    check("judge verifies the trace (DLEQ) and the registration signature",
          judge_trace(ta.Ppub, M, RIDt, Z, proof, rec[2], rec[3]))
    check("judge rejects a TA claim naming a different RID",
          not judge_trace(ta.Ppub, M, b"OTHER".ljust(32, b"\0"), Z, proof, rec[2], rec[3]))

    # Malicious TA framing: TA makes its own X' for RID but has no regSig on X'.
    xf = rand_scalar()
    Xf = mul(xf, P)
    check("framing TA cannot show a registration signature for its own X'",
          not lt_verify(v.LPK, b"REG" + RID + enc_point(Xf) + enc_int(ep, 4), rec[2]))

    # Revocation
    for PID1 in ta.revoke(RID):
        ver.crl.add(enc_point(PID1))
    v.precompute(ep, 1)
    check("revoked pseudonym is rejected", ver.verify(v.sign(ep, b"x", now), now) == "revoked")

    # ---- attack demos (why the fixes matter) ----
    # (1) Nonce reuse leaks the signing key.
    ps = v.pseudonyms[ep]
    k = rand_scalar()
    K = mul(k, P)
    h1 = H3(b"m1", ps["PID1"], ps["PID2"], ep, ps["X"], K, now)
    h2 = H3(b"m2", ps["PID1"], ps["PID2"], ep, ps["X"], K, now)
    s1, s2 = (k + h1 * ps["sk"]) % q, (k + h2 * ps["sk"]) % q
    check("DEMO: one reused nonce reveals sk",
          (s1 - s2) * pow(h1 - h2, -1, q) % q == ps["sk"])
    # (2) TA reusing r for two partial keys reveals the master key s.
    w = Vehicle(b"VEH-R".ljust(32, b"\0"), ta.Ppub)
    r = rand_scalar()
    _, X1, g1 = w.request(ep + 1)
    _, X2, g2 = w.request(ep + 2)
    P1, P2a, _, d1 = ta.issue(w.RID, X1, ep + 1, g1, w.LPK, r=r)
    _, P2b, _, d2 = ta.issue(w.RID, X2, ep + 2, g2, w.LPK, r=r)
    hA, hB = H2(P1, P2a, X1, ep + 1), H2(P1, P2b, X2, ep + 2)
    check("DEMO: TA reusing r reveals master key s",
          (d1 - d2) * pow(hA - hB, -1, q) % q == ta.s)

    print(f"\n{sum(results)}/{len(results)} checks passed")
    raise SystemExit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
