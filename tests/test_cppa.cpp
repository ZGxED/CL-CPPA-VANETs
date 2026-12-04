// Correctness and attack tests for CL-CPPA v2.
//
// Each test is labelled with the requirement (R1-R8, official list) or attack
// (A1-A12, docs/security-analysis.md) it exercises. Three kinds of result:
//   PASS        the scheme behaves as specified (attack fails / honest use works)
//   DEMO        an attack that SUCCEEDS when a v2 rule is broken: shows why the rule exists
//   LIMITATION  a known limitation (see docs/security-analysis.md, limitations): the attack succeeds by design
// A test only fails the run if its expectation is not met.
#include "cppa.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

using namespace cppa;

namespace {
int g_run = 0, g_failed = 0;

void expect(bool cond, const char* kind, const std::string& label) {
  ++g_run;
  if (!cond) ++g_failed;
  std::printf("%-10s %s%s\n", cond ? kind : "FAIL", label.c_str(), cond ? "" : "   <-- unexpected");
}
void pass(bool c, const std::string& l) { expect(c, "PASS", l); }
void demo(bool c, const std::string& l) { expect(c, "DEMO", l); }
void limitation(bool c, const std::string& l) { expect(c, "LIMITATION", l); }

B32 rid(const char* s) {
  B32 r{};
  std::memcpy(r.data(), s, std::min<size_t>(std::strlen(s), 32));
  return r;
}
Bytes bytes(const char* s) { return Bytes(s, s + std::strlen(s)); }

constexpr uint64_t kSec = 1000000;
constexpr uint64_t kL = 300 * kSec;
constexpr uint32_t kEp = 5900000;  // some epoch (~2026)
constexpr uint64_t kNow = uint64_t(kEp) * kL + 10 * kSec;

struct World {
  RegistrationAuthority ra;
  TA ta{ra};
  Vehicle make_vehicle(const char* name) {
    EcdsaKeyPair lt = EcdsaKeyPair::generate();
    ra.certify(rid(name), lt.pub);
    return Vehicle(rid(name), ta.Ppub(), std::move(lt));
  }
  bool enrol(Vehicle& v, uint32_t ep, size_t pool = 8) {
    auto resp = ta.issue(v.request(ep));
    if (!resp || !v.install(*resp)) return false;
    v.precompute(ep, pool);
    return true;
  }
  Verifier verifier() { return Verifier(ta.Ppub(), ta.crl_pub()); }
};

Beacon tamper_scalar(Beacon b) {
  b.sigma[31] ^= 1;
  return b;
}
}  // namespace

int main() {
  Curve& C = Curve::get();
  World w;
  Vehicle alice = w.make_vehicle("VIN-ALICE-0001");
  pass(w.enrol(alice, kEp), "issuance: vehicle accepts a correct partial key (dP = PID1 + h_i Ppub)");

  std::puts("\n-- R1 message authentication / R7 modification (A4) --");
  {
    Verifier v = w.verifier();
    Beacon b = alice.sign(kEp, bytes("pos=30.0444,31.2357;v=14.2"), kNow);
    pass(v.verify(b, kNow) == Result::Ok, "valid beacon is accepted");
    bool ok = false;
    const EC_POINT* PK = v.public_key(b.pid, &ok);
    pass(ok && v.equation(b, PK, false) && v.equation(b, PK, true),
         "combined and separate verification equations agree");
    struct Case { const char* name; void (*f)(Beacon&); };
    const Case cases[] = {
        {"m", [](Beacon& x) { x.m[0] ^= 1; }},
        {"t", [](Beacon& x) { x.t += 1; }},
        {"sigma", [](Beacon& x) { x.sigma[31] ^= 1; }},
        {"K", [](Beacon& x) { x.K = Curve::get().enc(Curve::get().mul_g(Curve::get().rand_scalar().get()).get()); }},
        {"X", [](Beacon& x) { x.pid.X = Curve::get().enc(Curve::get().mul_g(Curve::get().rand_scalar().get()).get()); }},
        {"PID1", [](Beacon& x) { x.pid.PID1 = Curve::get().enc(Curve::get().mul_g(Curve::get().rand_scalar().get()).get()); }},
        {"PID2", [](Beacon& x) { x.pid.PID2[0] ^= 1; }},
        {"ep", [](Beacon& x) { x.pid.ep += 1; }},
    };
    for (const auto& c : cases) {
      Beacon t = b;
      c.f(t);
      Verifier fresh = w.verifier();
      pass(fresh.verify(t, kNow) != Result::Ok, std::string("modified field ") + c.name + " is rejected");
    }
    Bytes wire = b.serialize_full();
    wire[wire.size() - 1] ^= 0x01;  // flip a bit in m on the wire
    auto parsed = Beacon::parse_full(wire);
    pass(parsed && w.verifier().verify(*parsed, kNow) == Result::BadSignature,
         "bit flip on the serialized wire message is rejected");
  }

  std::puts("\n-- R8 replay (A3) --");
  {
    Verifier v = w.verifier();
    Beacon b = alice.sign(kEp, bytes("brake"), kNow);
    pass(v.verify(b, kNow) == Result::Ok, "first copy accepted");
    pass(v.verify(b, kNow + 200000) == Result::Replay, "replay 0.2 s later (inside delta t) is rejected by the cache");
    pass(w.verifier().verify(b, kNow + 5 * kSec) == Result::Stale, "replay 5 s later is rejected as stale");
    Beacon future = alice.sign(kEp, bytes("x"), kNow + 3 * kSec);
    pass(w.verifier().verify(future, kNow) == Result::Stale, "timestamp too far in the future is rejected");
    Beacon old = alice.sign(kEp, bytes("x"), kNow);
    pass(w.verifier().verify(old, uint64_t(kEp + 2) * kL) != Result::Ok,
         "beacon used outside its pseudonym's epoch is rejected");
  }

  std::puts("\n-- R6 impersonation / A1 forgery / A2 impersonation --");
  {
    // Self-made pseudonym: attacker picks PID1 = aP, X = bP, knows a + b, never contacts TA.
    BN a = C.rand_scalar(), bb = C.rand_scalar(), k = C.rand_scalar();
    Beacon f;
    f.m = bytes("fake");
    f.pid.PID1 = C.enc(C.mul_g(a.get()).get());
    RAND_bytes(f.pid.PID2.data(), 32);
    f.pid.ep = kEp;
    f.pid.X = C.enc(C.mul_g(bb.get()).get());
    f.K = C.enc(C.mul_g(k.get()).get());
    f.t = kNow;
    BN h = H3(f.m, f.pid, f.K, f.t);
    f.sigma = C.enc(C.add(k.get(), C.mul(h.get(), C.add(a.get(), bb.get()).get()).get()).get());
    pass(w.verifier().verify(f, kNow) == Result::BadSignature,
         "pseudonym made without the TA is rejected (Type I, no partial key)");

    // Key replacement: take Alice's pseudonym, replace X with the attacker's own X' = x'P.
    Beacon real = alice.sign(kEp, bytes("hi"), kNow);
    BN x2 = C.rand_scalar(), k2 = C.rand_scalar();
    Beacon r = real;
    r.pid.X = C.enc(C.mul_g(x2.get()).get());
    r.K = C.enc(C.mul_g(k2.get()).get());
    r.m = bytes("forged");
    BN h2 = H3(r.m, r.pid, r.K, r.t);
    r.sigma = C.enc(C.add(k2.get(), C.mul(h2.get(), x2.get()).get()).get());
    pass(w.verifier().verify(r, kNow) == Result::BadSignature,
         "public-key replacement on a real pseudonym is rejected (X is bound into h_i)");

    // A vehicle cannot sign under another vehicle's pseudonym with its own key.
    Vehicle eve = w.make_vehicle("VIN-EVE-0666");
    w.enrol(eve, kEp);
    Beacon e = eve.sign(kEp, bytes("I am Alice"), kNow);
    e.pid = alice.pseudonym(kEp);
    pass(w.verifier().verify(e, kNow) == Result::BadSignature,
         "vehicle signing under someone else's pseudonym is rejected");

    // Vehicle-side: a forged partial key is detected at installation.
    Vehicle bob = w.make_vehicle("VIN-BOB-0002");
    auto resp = w.ta.issue(bob.request(kEp));
    resp->d[31] ^= 1;
    pass(!bob.install(*resp), "vehicle rejects a corrupted partial key d");
  }

  std::puts("\n-- R1 + DoS (A12): batch verification --");
  {
    std::vector<Beacon> batch;
    std::vector<Vehicle> fleet;
    for (int i = 0; i < 40; ++i) {
      fleet.push_back(w.make_vehicle(("VIN-FLEET-" + std::to_string(i)).c_str()));
      w.enrol(fleet.back(), kEp, 2);
      batch.push_back(fleet.back().sign(kEp, bytes("beacon"), kNow));
    }
    pass(w.verifier().batch_verify(batch, kNow, false), "batch of 40 valid beacons accepted");
    pass(w.verifier().batch_verify(batch, kNow, true), "batch of 40 valid beacons accepted (multi-scalar)");
    auto bad = batch;
    bad[7] = tamper_scalar(bad[7]);
    bad[31].m[0] ^= 1;
    pass(!w.verifier().batch_verify(bad, kNow, false), "batch with 2 bad beacons rejected");
    pass(!w.verifier().batch_verify(bad, kNow, true), "batch with 2 bad beacons rejected (multi-scalar)");
    auto idx = w.verifier().find_invalid(bad, kNow);
    pass(idx.size() == 2 && idx[0] == 7 && idx[1] == 31, "binary search locates exactly beacons 7 and 31");
    // Two invalid signatures crafted to cancel out pass an unweighted sum but not the weighted one.
    auto cancel = batch;
    BN one = C.new_bn();
    BN_one(one.get());
    BN s0 = C.dec(cancel[0].sigma), s1 = C.dec(cancel[1].sigma);
    cancel[0].sigma = C.enc(C.add(s0.get(), one.get()).get());
    cancel[1].sigma = C.enc(C.sub(s1.get(), one.get()).get());
    pass(!w.verifier().batch_verify(cancel, kNow), "two errors that cancel in a plain sum are caught by random weights");
  }

  std::puts("\n-- R2 privacy / R4 anonymity / R5 unlinkability (A6, A7) --");
  {
    Beacon b = alice.sign(kEp, bytes("x"), kNow);
    Bytes wire = b.serialize_full();
    B32 R = rid("VIN-ALICE-0001");
    bool found = false;
    for (size_t i = 0; i + 14 <= wire.size(); ++i)
      if (std::memcmp(wire.data() + i, R.data(), 14) == 0) found = true;
    pass(!found, "real identity does not appear in the beacon bytes");
    w.enrol(alice, kEp + 1);
    Beacon b2 = alice.sign(kEp + 1, bytes("x"), uint64_t(kEp + 1) * kL + kSec);
    pass(b.pid.PID1 != b2.pid.PID1 && b.pid.X != b2.pid.X && b.pid.PID2 != b2.pid.PID2,
         "two epochs: PID1, PID2, X all different (no common field)");
    Beacon b3 = alice.sign(kEp, bytes("y"), kNow + 100000);
    limitation(b.pid == b3.pid, "within one epoch all beacons share PID/X, so they are linkable (by design)");
  }

  std::puts("\n-- R3 traceability / A8 malicious TA --");
  {
    Beacon b = alice.sign(kEp, bytes("bad behaviour"), kNow);
    TraceEvidence ev = w.ta.trace(b.pid);
    pass(ev.RID == rid("VIN-ALICE-0001"), "TA recovers the real identity from the pseudonym");
    pass(judge_trace(w.ta.Ppub(), w.ra, b.pid, ev), "judge verifies DLEQ proof + vehicle's registration signature");
    TraceEvidence lie = ev;
    lie.RID = rid("VIN-BOB-0002");
    pass(!judge_trace(w.ta.Ppub(), w.ra, b.pid, lie), "judge rejects a TA claim naming the wrong vehicle");
    TraceEvidence badz = ev;
    badz.Z = C.enc(C.mul_g(C.rand_scalar().get()).get());
    pass(!judge_trace(w.ta.Ppub(), w.ra, b.pid, badz), "judge rejects a wrong Z (DLEQ fails)");

    // Framing: TA creates its own X' for Alice's RID. It has no regSig by Alice for X'.
    BN xf = C.rand_scalar();
    IssueRequest fake;
    fake.RID = rid("VIN-ALICE-0001");
    fake.X = C.enc(C.mul_g(xf.get()).get());
    fake.ep = kEp + 7;
    fake.regSig = ev.regSig;  // best it has: Alice's signature for a different X
    std::string why;
    bool refused = !w.ta.issue(fake, &why);
    pass(refused, "honest TA code refuses a request without a valid regSig (" + why + ")");
    BN r = C.rand_scalar();
    IssueResponse forged = w.ta.issue_with_r_unsafe(fake, r.get());  // malicious TA bypasses its checks
    BN d = C.dec(forged.d);
    BN skf = C.add(xf.get(), d.get());
    BN k = C.rand_scalar();
    Beacon fb;
    fb.m = bytes("framed");
    fb.pid = forged.pid;
    fb.K = C.enc(C.mul_g(k.get()).get());
    fb.t = uint64_t(kEp + 7) * kL + kSec;
    BN h = H3(fb.m, fb.pid, fb.K, fb.t);
    fb.sigma = C.enc(C.add(k.get(), C.mul(h.get(), skf.get()).get()).get());
    Verifier v = w.verifier();
    limitation(v.verify(fb, fb.t) == Result::Ok,
               "malicious TA CAN make a pseudonym in Alice's name that verifies (receivers cannot tell)");
    TraceEvidence fev = w.ta.trace(fb.pid);
    pass(fev.RID == rid("VIN-ALICE-0001") && !judge_trace(w.ta.Ppub(), w.ra, fb.pid, fev),
         "...but in a dispute the judge rejects it: no registration signature by Alice for X'");
  }

  std::puts("\n-- A11 Sybil / issuance policy --");
  {
    Vehicle carl = w.make_vehicle("VIN-CARL-0003");
    pass(w.enrol(carl, kEp), "first pseudonym for (RID, ep) issued");
    std::string why;
    bool r1 = !w.ta.issue(carl.request(kEp), &why);
    pass(r1, "second pseudonym for the same (RID, ep) refused (" + why + ")");
    IssueRequest unreg = carl.request(kEp + 1);
    unreg.RID = rid("VIN-NOT-REGISTERED");
    bool r2 = !w.ta.issue(unreg, &why);
    pass(r2, "request for an identity not certified by the RA refused (" + why + ")");
    IssueRequest bad = carl.request(kEp + 2);
    bad.X = C.enc(C.mul_g(C.rand_scalar().get()).get());  // valid point, not the signed one
    bool r3 = !w.ta.issue(bad, &why);
    pass(r3, "request whose X does not match regSig refused (" + why + ")");
  }

  std::puts("\n-- Revocation --");
  {
    Vehicle dave = w.make_vehicle("VIN-DAVE-0004");
    w.enrol(dave, kEp);
    Verifier v = w.verifier();
    Beacon before = dave.sign(kEp, bytes("x"), kNow);
    pass(v.verify(before, kNow) == Result::Ok, "beacon accepted before revocation");
    w.ta.revoke(rid("VIN-DAVE-0004"));
    Crl crl = w.ta.make_crl(kEp);
    pass(v.install_crl(crl), "signed CRL accepted");
    pass(v.verify(dave.sign(kEp, bytes("y"), kNow + 1000), kNow + 1000) == Result::Revoked,
         "revoked pseudonym rejected");
    pass(v.verify(alice.sign(kEp, bytes("z"), kNow + 1000), kNow + 1000) == Result::Ok,
         "other vehicles unaffected");
    pass(!w.ta.issue(dave.request(kEp + 1)), "revoked vehicle gets no new pseudonyms");
    Crl forged = crl;
    forged.entries.clear();
    forged.version += 10;
    pass(!w.verifier().install_crl(forged), "CRL with a broken signature rejected");
    Crl replayed = crl;
    pass(!v.install_crl(replayed), "older/same CRL version not re-installed (no rollback)");
    std::printf("           CRL wire size with %zu entry: %zu bytes\n", crl.entries.size(), crl.wire_size());
  }

  std::puts("\n-- Input validation (F10) --");
  {
    Beacon b = alice.sign(kEp, bytes("v"), kNow);
    Beacon off = b;
    off.K[0] = 0x04;
    pass(w.verifier().verify(off, kNow) == Result::BadEncoding, "invalid point prefix rejected");
    Beacon nc = b;
    for (int i = 0; i < 200; ++i) {  // find an x with no curve point
      nc.K[1 + (i % 32)] ^= uint8_t(i + 1);
      if (!C.dec(nc.K)) break;
    }
    pass(!C.dec(nc.K) && w.verifier().verify(nc, kNow) != Result::Ok, "off-curve K rejected");
    Beacon big = b;
    big.sigma.fill(0xff);
    pass(w.verifier().verify(big, kNow) == Result::BadScalar, "sigma >= q rejected");
    Beacon zero = b;
    zero.sigma.fill(0);
    pass(w.verifier().verify(zero, kNow) == Result::BadScalar, "sigma = 0 rejected");
  }

  std::puts("\n-- Cached mode and sizes --");
  {
    Verifier v = w.verifier();
    Beacon first = alice.sign(kEp, bytes("m"), kNow);
    pass(first.serialize_full().size() == 175 + 1, "full beacon overhead = 175 bytes");
    pass(v.verify(*Beacon::parse_full(first.serialize_full()), kNow) == Result::Ok, "full wire beacon verifies");
    Beacon next = alice.sign(kEp, bytes("m"), kNow + 100000);
    Bytes cw = next.serialize_cached();
    pass(cw.size() == 77 + 1, "cached beacon overhead = 77 bytes");
    pass(v.verify_cached(*CachedBeacon::parse(cw), kNow + 100000) == Result::Ok,
         "cached-mode beacon verifies after one full beacon");
    pass(w.verifier().verify_cached(*CachedBeacon::parse(cw), kNow + 100000) == Result::UnknownTag,
         "cached-mode beacon to a receiver without cache entry -> unknown tag (needs full beacon)");
  }

  std::puts("\n-- A10 nonce handling --");
  {
    Vehicle erin = w.make_vehicle("VIN-ERIN-0005");
    w.enrol(erin, kEp, 64);
    std::set<B33> Ks;
    for (int i = 0; i < 64; ++i) Ks.insert(erin.sign(kEp, bytes("n"), kNow).K);
    pass(Ks.size() == 64, "64 signatures use 64 distinct nonces K");
    // Demo: what a reused nonce does (the v2 pool deletes each (k, K) after use).
    const BIGNUM* sk = erin.sk_for_demo(kEp);
    BN k = C.rand_scalar();
    B33 K = C.enc(C.mul_g(k.get()).get());
    const Pseudonym& pid = erin.pseudonym(kEp);
    BN h1 = H3(bytes("m1"), pid, K, kNow), h2 = H3(bytes("m2"), pid, K, kNow);
    BN s1 = C.add(k.get(), C.mul(h1.get(), sk).get()), s2 = C.add(k.get(), C.mul(h2.get(), sk).get());
    BN dh = C.sub(h1.get(), h2.get());
    BN inv = C.new_bn();
    BN_mod_inverse(inv.get(), dh.get(), C.order(), C.ctx());
    BN rec = C.mul(C.sub(s1.get(), s2.get()).get(), inv.get());
    demo(BN_cmp(rec.get(), sk) == 0, "one reused nonce reveals the signing key sk = (s1-s2)/(h1-h2)");
  }

  std::puts("\n-- A9 collusion / TA nonce r --");
  {
    // Demo: if the TA reuses r for two partial keys, two colluding vehicles recover s.
    Vehicle f1 = w.make_vehicle("VIN-COLL-0001");
    BN r = C.rand_scalar();
    IssueRequest q1 = f1.request(kEp + 20), q2 = f1.request(kEp + 21);
    IssueResponse p1 = w.ta.issue_with_r_unsafe(q1, r.get()), p2 = w.ta.issue_with_r_unsafe(q2, r.get());
    BN d1 = C.dec(p1.d), d2 = C.dec(p2.d), h1 = H2(p1.pid), h2 = H2(p2.pid);
    BN inv = C.new_bn();
    BN_mod_inverse(inv.get(), C.sub(h1.get(), h2.get()).get(), C.order(), C.ctx());
    BN s = C.mul(C.sub(d1.get(), d2.get()).get(), inv.get());
    demo(BN_cmp(s.get(), w.ta.master_key_for_demo()) == 0,
         "TA reusing r for two partial keys reveals the master key s (v2 requires fresh r)");
    // With fresh r, the same computation gives garbage.
    Vehicle f2 = w.make_vehicle("VIN-COLL-0002");
    w.enrol(f2, kEp + 20);
    w.enrol(f2, kEp + 21);
    pass(f2.pseudonym(kEp + 20).PID1 != f2.pseudonym(kEp + 21).PID1, "honest TA uses a fresh r (distinct PID1)");
  }

  std::puts("\n-- A5 MITM / relay --");
  {
    Beacon b = alice.sign(kEp, bytes("pos=30.0444,31.2357"), kNow);
    Verifier here = w.verifier(), far = w.verifier();
    here.verify(b, kNow);
    limitation(far.verify(b, kNow + 300000) == Result::Ok,
               "a fresh beacon relayed to a distant receiver within delta t is accepted (signature has no location)");
  }

  std::printf("\n%d checks, %d failed\n", g_run, g_failed);
  return g_failed == 0 ? 0 : 1;
}
