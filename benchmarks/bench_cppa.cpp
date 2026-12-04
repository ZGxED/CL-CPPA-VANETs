// Benchmarks for CL-CPPA v2 on OpenSSL (P-256).
//
// Usage: bench_cppa [results.csv] [iterations]
// Prints the environment and a markdown table; writes CSV if a path is given.
// All timings are wall-clock, single thread, per operation, in microseconds.
#include "cppa.hpp"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <vector>

using namespace cppa;
using Clock = std::chrono::steady_clock;

namespace {
struct Row {
  std::string group, name;
  size_t n;  // batch size (1 for single ops)
  double median, mean, p5, p95;
  size_t iters;
};
std::vector<Row> g_rows;

// Times fn(i) for i in [0, iters) after a warm-up; `inner` calls per sample for
// very fast operations. Records per-operation microseconds.
void bench(const std::string& group, const std::string& name, size_t iters,
           const std::function<void(size_t)>& fn, size_t n = 1, size_t inner = 1) {
  for (size_t i = 0; i < std::min<size_t>(iters / 10 + 1, 50); ++i) fn(i);  // warm-up
  std::vector<double> us;
  us.reserve(iters);
  for (size_t i = 0; i < iters; ++i) {
    auto t0 = Clock::now();
    for (size_t j = 0; j < inner; ++j) fn(i * inner + j);
    auto t1 = Clock::now();
    us.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count() / double(inner));
  }
  std::sort(us.begin(), us.end());
  double mean = 0;
  for (double u : us) mean += u;
  mean /= double(us.size());
  auto pct = [&](double p) { return us[std::min(us.size() - 1, size_t(p * double(us.size())))]; };
  g_rows.push_back({group, name, n, pct(0.5), mean, pct(0.05), pct(0.95), iters});
  std::fprintf(stderr, "  %-48s %10.2f us\n", name.c_str(), pct(0.5));
}

B32 rid(int i) {
  B32 r{};
  std::snprintf(reinterpret_cast<char*>(r.data()), 32, "VIN-BENCH-%06d", i);
  return r;
}

std::string cpu_model() {
  std::ifstream f("/proc/cpuinfo");
  std::string line;
  while (std::getline(f, line))
    if (line.rfind("model name", 0) == 0) return line.substr(line.find(':') + 2);
  return "unknown";
}

constexpr uint64_t kSec = 1000000, kL = 300 * kSec;
constexpr uint32_t kEp = 5900000;
constexpr uint64_t kNow = uint64_t(kEp) * kL + 10 * kSec;
}  // namespace

int main(int argc, char** argv) {
  const char* csv = argc > 1 ? argv[1] : nullptr;
  const size_t N = argc > 2 ? std::stoul(argv[2]) : 2000;
  Curve& C = Curve::get();

  std::printf("## Environment\n\n");
  std::printf("- CPU: %s\n", cpu_model().c_str());
  std::printf("- Library: %s\n", OpenSSL_version(OPENSSL_VERSION));
  std::printf("- Compiler: g++ %s, flags: Release (-O3 via CMake default)\n", __VERSION__);
  std::printf("- Curve: P-256 (secp256r1); single thread; %zu iterations per single op\n\n", N);

  // ------------------------------------------------------------ inputs
  std::vector<BN> ks, smalls;
  std::vector<Pt> pts;
  std::vector<B33> encs;
  for (size_t i = 0; i < 256; ++i) {
    ks.push_back(C.rand_scalar());
    smalls.push_back(C.rand_bits(80));
    pts.push_back(C.mul_g(C.rand_scalar().get()));
    encs.push_back(C.enc(pts.back().get()));
  }
  auto K = [&](size_t i) { return ks[i % 256].get(); };
  auto Q = [&](size_t i) { return pts[i % 256].get(); };

  std::fprintf(stderr, "primitives\n");
  bench("primitive", "Tm  scalar mult, fixed base (k*P)", N, [&](size_t i) { C.mul_g(K(i)); });
  bench("primitive", "Tm  scalar mult, variable base (k*Q)", N, [&](size_t i) { C.mul(Q(i), K(i)); });
  bench("primitive", "Ts  80-bit scalar mult, variable base", N, [&](size_t i) { C.mul(Q(i), smalls[i % 256].get()); });
  bench("primitive", "Tmm double mult a*P + b*Q (interleaved)", N, [&](size_t i) { C.mul2(K(i), Q(i + 1), K(i + 2)); });
  bench("primitive", "Ta  point addition", N, [&](size_t i) { C.add(Q(i), Q(i + 1)); }, 1, 100);
  bench("primitive", "point decompression (33 B -> point)", N, [&](size_t i) { C.dec(encs[i % 256]); }, 1, 10);
  bench("primitive", "point compression (point -> 33 B)", N, [&](size_t i) { C.enc(Q(i)); }, 1, 10);
  bench("primitive", "mod-q multiplication", N, [&](size_t i) { C.mul(K(i), K(i + 1)); }, 1, 100);
  Bytes m64(64, 0x5a);
  Pseudonym pid0{encs[0], {}, kEp, encs[1]};
  bench("primitive", "Th  H3 (SHA-512 mod q, 64-B payload)", N, [&](size_t i) { H3(m64, pid0, encs[i % 256], i); }, 1, 100);
  bench("primitive", "Th  H1 (SHA-256)", N, [&](size_t i) { H1(encs[i % 256], encs[0], kEp); }, 1, 100);
  B32 rho{};
  bench("primitive", "Hn  nonce (HMAC-SHA-512)", N, [&](size_t i) { Hn(K(i), i, rho); }, 1, 10);
  EcdsaKeyPair ek = EcdsaKeyPair::generate();
  Bytes msg(133, 1);
  Sig64 esig = ecdsa_sign(ek.priv.get(), msg);
  bench("primitive", "ECDSA-P256 sign (OpenSSL)", N, [&](size_t) { ecdsa_sign(ek.priv.get(), msg); });
  bench("primitive", "ECDSA-P256 verify (OpenSSL)", N, [&](size_t) { ecdsa_verify(ek.pub.get(), msg, esig); });

  // ------------------------------------------------------------ protocol
  std::fprintf(stderr, "protocol\n");
  RegistrationAuthority ra;
  TA ta(ra);
  const size_t NV = 256;
  std::vector<Vehicle> fleet;
  for (size_t i = 0; i < NV; ++i) {
    EcdsaKeyPair lt = EcdsaKeyPair::generate();
    ra.certify(rid(int(i)), lt.pub);
    fleet.emplace_back(rid(int(i)), ta.Ppub(), std::move(lt));
  }
  // Issuance: each iteration uses a new epoch so the one-per-epoch policy holds.
  // A running counter (not the loop index) keeps every (vehicle, epoch) unique,
  // including the warm-up calls, so no request is a duplicate.
  std::vector<IssueRequest> reqs;
  size_t rc = 0;
  bench("issuance", "vehicle: make request (x, X, regSig)", N / 4, [&](size_t) {
    size_t c = rc++;
    reqs.push_back(fleet[c % NV].request(kEp + 1000 + uint32_t(c / NV)));
  });
  std::vector<IssueResponse> resps;
  size_t ri = 0;
  bench("issuance", "TA: issue pseudonym (verify regSig, PID, d)", N / 4, [&](size_t) {
    auto r = ta.issue(reqs[ri++]);
    if (!r) { std::fprintf(stderr, "issue refused\n"); std::exit(1); }
    resps.push_back(*r);
  });
  size_t ii = 0;
  bench("issuance", "vehicle: install (check dP, sk = x + d)", N / 4, [&](size_t) {
    if (!fleet[ii % NV].install(resps[ii])) { std::fprintf(stderr, "install failed\n"); std::exit(1); }
    ++ii;
  });

  // Current epoch pseudonyms for the fleet.
  for (auto& v : fleet) {
    v.install(*ta.issue(v.request(kEp)));
  }
  Vehicle& car = fleet[0];
  bench("signing", "offline: precompute one (k, K)", N, [&](size_t) { car.precompute(kEp, 1); });
  car.precompute(kEp, N + 100);
  Bytes beacon_m(64, 0x42);
  std::vector<Beacon> signed_b;
  signed_b.reserve(N + 100);
  bench("signing", "online: sign beacon (H3 + 1 mod mult)", N,
        [&](size_t i) { signed_b.push_back(car.sign(kEp, beacon_m, kNow + i)); });
  while (signed_b.size() < N + 100) signed_b.push_back(car.sign(kEp, beacon_m, kNow + signed_b.size()));

  Verifier v(ta.Ppub(), ta.crl_pub());
  bench("verification", "verify, first beacon of a pseudonym (no PK cache)", N, [&](size_t i) {
    v.clear_caches();
    v.verify(signed_b[i % signed_b.size()], kNow);
  });
  v.clear_caches();
  bench("verification", "verify, cached PK (full Phase C)", N,
        [&](size_t i) { v.clear_replay_cache(); v.verify(signed_b[i % signed_b.size()], kNow); });
  bool ok = false;
  const EC_POINT* PK = v.public_key(car.pseudonym(kEp), &ok);
  bench("verification", "equation only, separate (sigma*P, h*PK)", N,
        [&](size_t i) { v.equation(signed_b[i % signed_b.size()], PK, false); });
  bench("verification", "equation only, combined (one double mult)", N,
        [&](size_t i) { v.equation(signed_b[i % signed_b.size()], PK, true); });
  bench("verification", "cheap checks only (time, epoch, CRL, replay, sigma range)", N,
        [&](size_t i) { v.clear_replay_cache(); v.cheap_checks(signed_b[i % signed_b.size()], kNow); });
  Bytes cw = signed_b[0].serialize_cached();
  bench("verification", "parse cached-mode wire beacon (77 B + m)", N,
        [&](size_t) { CachedBeacon::parse(cw); }, 1, 10);

  // Batch verification: n beacons from n distinct vehicles, PKs cached (steady state).
  std::fprintf(stderr, "batch\n");
  std::vector<Beacon> pool;
  for (size_t i = 0; i < NV; ++i) {
    fleet[i].precompute(kEp, 1);
    pool.push_back(fleet[i].sign(kEp, beacon_m, kNow));
  }
  for (size_t n : {10, 25, 50, 100, 200}) {
    std::vector<Beacon> batch(pool.begin(), pool.begin() + long(n));
    Verifier bv(ta.Ppub(), ta.crl_pub());
    bv.batch_verify(batch, kNow);  // warm PK cache
    size_t reps = std::max<size_t>(20, 4000 / n);
    bench("batch", "batch verify, n separate mults", reps,
          [&](size_t) { bv.clear_replay_cache(); bv.batch_verify(batch, kNow, false); }, n);
    bench("batch", "batch verify, multi-scalar (EC_POINTs_mul)", reps,
          [&](size_t) { bv.clear_replay_cache(); bv.batch_verify(batch, kNow, true); }, n);
    bench("batch", "n single verifications (cached PK)", reps, [&](size_t) {
      bv.clear_replay_cache();
      for (const auto& b : batch) bv.verify(b, kNow);
    }, n);
  }

  // Tracing and revocation.
  std::fprintf(stderr, "tracing/revocation\n");
  const Pseudonym& tp = car.pseudonym(kEp);
  TraceEvidence ev = ta.trace(tp);
  bench("tracing", "TA: trace + DLEQ proof", N / 4, [&](size_t) { ta.trace(tp); });
  bench("tracing", "judge: verify DLEQ + RID + regSig", N / 4, [&](size_t) { judge_trace(ta.Ppub(), ra, tp, ev); });
  ta.revoke(rid(7));
  Crl crl = ta.make_crl(kEp);
  bench("revocation", "TA: build + sign CRL (1 revoked vehicle)", N / 4, [&](size_t) { ta.make_crl(kEp); });
  Verifier rv(ta.Ppub(), ta.crl_pub());
  bench("revocation", "receiver: verify CRL signature (ECDSA)", N / 4,
        [&](size_t) { rv.install_crl(crl); });  // signature is checked before the version

  // ------------------------------------------------------------- output
  std::printf("## Results (microseconds per operation; batch rows are per whole batch)\n\n");
  std::printf("| Group | Operation | n | median | mean | p5 | p95 | iters |\n|---|---|---|---|---|---|---|---|\n");
  for (const auto& r : g_rows)
    std::printf("| %s | %s | %zu | %.2f | %.2f | %.2f | %.2f | %zu |\n", r.group.c_str(), r.name.c_str(), r.n,
                r.median, r.mean, r.p5, r.p95, r.iters);
  if (csv) {
    std::ofstream f(csv);
    f << "group,operation,n,median_us,mean_us,p5_us,p95_us,iterations\n";
    for (const auto& r : g_rows)
      f << r.group << ",\"" << r.name << "\"," << r.n << "," << r.median << "," << r.mean << "," << r.p5 << ","
        << r.p95 << "," << r.iters << "\n";
  }
  return 0;
}
