// CL-CPPA v2 reference implementation. See cppa.hpp and docs/scheme.md.
#define OPENSSL_SUPPRESS_DEPRECATED  // EC_POINTs_mul (multi-scalar batch only)
#include "cppa.hpp"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace cppa {

namespace {
[[noreturn]] void fail(const char* what) {
  char buf[256];
  ERR_error_string_n(ERR_get_error(), buf, sizeof buf);
  throw std::runtime_error(std::string(what) + ": " + buf);
}
void check(int ok, const char* what) {
  if (ok != 1) fail(what);
}
void put_u32(Bytes& b, uint32_t v) {
  for (int i = 3; i >= 0; --i) b.push_back(uint8_t(v >> (8 * i)));
}
void put_u64(Bytes& b, uint64_t v) {
  for (int i = 7; i >= 0; --i) b.push_back(uint8_t(v >> (8 * i)));
}
uint32_t get_u32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}
uint64_t get_u64(const uint8_t* p) {
  uint64_t v = 0;
  for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
  return v;
}
template <size_t N> void put(Bytes& b, const std::array<uint8_t, N>& a) {
  b.insert(b.end(), a.begin(), a.end());
}
template <size_t N> void get(std::array<uint8_t, N>& a, const uint8_t* p) {
  std::memcpy(a.data(), p, N);
}
}  // namespace

// ============================================================ Curve ====
Curve& Curve::get() {
  static Curve c;
  return c;
}

Curve::Curve() {
  g_ = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  if (!g_) fail("EC_GROUP_new_by_curve_name");
  q_ = EC_GROUP_get0_order(g_);
  ctx_ = BN_CTX_new();
  if (!ctx_) fail("BN_CTX_new");
}

Curve::~Curve() {
  BN_CTX_free(ctx_);
  EC_GROUP_free(g_);
}

BN Curve::new_bn() const {
  BIGNUM* b = BN_new();
  if (!b) fail("BN_new");
  return BN(b);
}

Pt Curve::new_pt() const {
  EC_POINT* p = EC_POINT_new(g_);
  if (!p) fail("EC_POINT_new");
  return Pt(p);
}

BN Curve::copy(const BIGNUM* a) const {
  BIGNUM* b = BN_dup(a);
  if (!b) fail("BN_dup");
  return BN(b);
}

Pt Curve::copy(const EC_POINT* A) const {
  EC_POINT* p = EC_POINT_dup(A, g_);
  if (!p) fail("EC_POINT_dup");
  return Pt(p);
}

BN Curve::rand_scalar() const {
  BN r = new_bn();
  do {
    check(BN_priv_rand_range(r.get(), q_), "BN_priv_rand_range");
  } while (BN_is_zero(r.get()));
  return r;
}

BN Curve::rand_bits(int bits) const {
  BN r = new_bn();
  check(BN_rand(r.get(), bits, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ODD), "BN_rand");
  return r;
}

BN Curve::add(const BIGNUM* a, const BIGNUM* b) const {
  BN r = new_bn();
  check(BN_mod_add(r.get(), a, b, q_, ctx_), "BN_mod_add");
  return r;
}

BN Curve::sub(const BIGNUM* a, const BIGNUM* b) const {
  BN r = new_bn();
  check(BN_mod_sub(r.get(), a, b, q_, ctx_), "BN_mod_sub");
  return r;
}

BN Curve::mul(const BIGNUM* a, const BIGNUM* b) const {
  BN r = new_bn();
  check(BN_mod_mul(r.get(), a, b, q_, ctx_), "BN_mod_mul");
  return r;
}

BN Curve::neg(const BIGNUM* a) const {
  BN zero = new_bn();
  BN_zero(zero.get());
  return sub(zero.get(), a);
}

Pt Curve::mul_g(const BIGNUM* k) const {
  Pt r = new_pt();
  check(EC_POINT_mul(g_, r.get(), k, nullptr, nullptr, ctx_), "EC_POINT_mul(G)");
  return r;
}

Pt Curve::mul(const EC_POINT* A, const BIGNUM* k) const {
  Pt r = new_pt();
  check(EC_POINT_mul(g_, r.get(), nullptr, A, k, ctx_), "EC_POINT_mul");
  return r;
}

Pt Curve::mul2(const BIGNUM* a, const EC_POINT* B, const BIGNUM* b) const {
  Pt r = new_pt();
  check(EC_POINT_mul(g_, r.get(), a, B, b, ctx_), "EC_POINT_mul(2)");
  return r;
}

Pt Curve::add(const EC_POINT* A, const EC_POINT* B) const {
  Pt r = new_pt();
  check(EC_POINT_add(g_, r.get(), A, B, ctx_), "EC_POINT_add");
  return r;
}

bool Curve::eq(const EC_POINT* A, const EC_POINT* B) const {
  return EC_POINT_cmp(g_, A, B, ctx_) == 0;
}

bool Curve::is_inf(const EC_POINT* A) const { return EC_POINT_is_at_infinity(g_, A) == 1; }

B33 Curve::enc(const EC_POINT* A) const {
  B33 out{};
  if (EC_POINT_point2oct(g_, A, POINT_CONVERSION_COMPRESSED, out.data(), out.size(), ctx_) !=
      out.size())
    fail("EC_POINT_point2oct");
  return out;
}

std::optional<Pt> Curve::dec(const B33& a) const {
  if (a[0] != 2 && a[0] != 3) return std::nullopt;
  Pt p = new_pt();
  // oct2point solves for y; it fails if x is not on the curve.
  if (EC_POINT_oct2point(g_, p.get(), a.data(), a.size(), ctx_) != 1) {
    ERR_clear_error();
    return std::nullopt;
  }
  if (is_inf(p.get()) || EC_POINT_is_on_curve(g_, p.get(), ctx_) != 1) return std::nullopt;
  return p;  // cofactor 1: every on-curve point except O is in the group
}

B32 Curve::enc(const BIGNUM* a) const {
  B32 out{};
  if (BN_bn2binpad(a, out.data(), 32) != 32) fail("BN_bn2binpad");
  return out;
}

BN Curve::dec(const B32& a) const {
  BIGNUM* b = BN_bin2bn(a.data(), 32, nullptr);
  if (!b) fail("BN_bin2bn");
  return BN(b);
}

BN Curve::dec_range(const B32& a, bool* ok) const {
  BN b = dec(a);
  *ok = !BN_is_zero(b.get()) && BN_cmp(b.get(), q_) < 0;
  return b;
}

// =========================================================== Hasher ====
Hasher::Hasher(const char* tag) {
  static const char kPrefix[] = "CLCPPA-";
  buf_.insert(buf_.end(), kPrefix, kPrefix + sizeof kPrefix - 1);
  buf_.insert(buf_.end(), tag, tag + std::strlen(tag));
}
Hasher& Hasher::raw(const uint8_t* p, size_t n) {
  buf_.insert(buf_.end(), p, p + n);
  return *this;
}
Hasher& Hasher::u32(uint32_t v) {
  put_u32(buf_, v);
  return *this;
}
Hasher& Hasher::u64(uint64_t v) {
  put_u64(buf_, v);
  return *this;
}
Hasher& Hasher::lp(const Bytes& m) {
  put_u32(buf_, uint32_t(m.size()));
  return raw(m.data(), m.size());
}
B32 Hasher::sha256() const {
  B32 out{};
  unsigned int n = 0;
  check(EVP_Digest(buf_.data(), buf_.size(), out.data(), &n, EVP_sha256(), nullptr), "sha256");
  return out;
}
BN Hasher::to_zq() const {
  uint8_t d[64];
  unsigned int n = 0;
  check(EVP_Digest(buf_.data(), buf_.size(), d, &n, EVP_sha512(), nullptr), "sha512");
  Curve& C = Curve::get();
  BN r = C.new_bn();
  BN_bin2bn(d, 64, r.get());
  check(BN_nnmod(r.get(), r.get(), C.order(), C.ctx()), "BN_nnmod");
  if (BN_is_zero(r.get())) BN_one(r.get());
  return r;
}

B32 H1(const B33& Z, const B33& PID1, uint32_t ep) {
  return Hasher("H1").arr(Z).arr(PID1).u32(ep).sha256();
}
BN H2(const Pseudonym& pid) {
  return Hasher("H2").arr(pid.PID1).arr(pid.PID2).arr(pid.X).u32(pid.ep).to_zq();
}
BN H3(const Bytes& m, const Pseudonym& pid, const B33& K, uint64_t t) {
  return Hasher("H3").lp(m).arr(pid.PID1).arr(pid.PID2).u32(pid.ep).arr(pid.X).arr(K).u64(t)
      .to_zq();
}
BN H4(const std::vector<B33>& points) {
  Hasher h("H4");
  for (const auto& p : points) h.arr(p);
  return h.to_zq();
}
Tag Htag(const Pseudonym& pid) {
  B32 d = Hasher("TAG").arr(pid.PID1).arr(pid.PID2).arr(pid.X).u32(pid.ep).sha256();
  Tag t;
  std::memcpy(t.data(), d.data(), t.size());
  return t;
}
BN Hn(const BIGNUM* sk, uint64_t ctr, const B32& rho) {
  Curve& C = Curve::get();
  B32 key = C.enc(sk);
  Bytes data;
  static const char kTag[] = "CLCPPA-NONCE";
  data.insert(data.end(), kTag, kTag + sizeof kTag - 1);
  put_u64(data, ctr);
  put(data, rho);
  uint8_t out[64];
  size_t n = 0;
  if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA512", nullptr, key.data(), key.size(),
                 data.data(), data.size(), out, sizeof out, &n))
    fail("HMAC-SHA512");
  OPENSSL_cleanse(key.data(), key.size());
  BN r = C.new_bn();
  BN_bin2bn(out, 64, r.get());
  OPENSSL_cleanse(out, sizeof out);
  check(BN_nnmod(r.get(), r.get(), C.order(), C.ctx()), "BN_nnmod");
  if (BN_is_zero(r.get())) BN_one(r.get());
  return r;
}
CrlEntry crl_entry(const B33& PID1) {
  B32 d = Hasher("CRL").arr(PID1).sha256();
  CrlEntry e;
  std::memcpy(e.data(), d.data(), e.size());
  return e;
}

// ============================================================ ECDSA ====
EcdsaKeyPair EcdsaKeyPair::generate() {
  EVP_PKEY* k = EVP_EC_gen("P-256");
  if (!k) fail("EVP_EC_gen");
  EcdsaKeyPair kp;
  kp.priv = PKey(k, PKeyDel());
  unsigned char* pub = nullptr;
  size_t n = EVP_PKEY_get1_encoded_public_key(k, &pub);
  if (n == 0) fail("get1_encoded_public_key");
  EVP_PKEY* p = EVP_PKEY_new();
  if (!p || EVP_PKEY_copy_parameters(p, k) != 1 ||
      EVP_PKEY_set1_encoded_public_key(p, pub, n) != 1)
    fail("public key copy");
  OPENSSL_free(pub);
  kp.pub = PKey(p, PKeyDel());
  return kp;
}

Sig64 ecdsa_sign(EVP_PKEY* priv, const Bytes& msg) {
  EVP_MD_CTX* mctx = EVP_MD_CTX_new();
  unsigned char der[80];
  size_t n = sizeof der;
  if (!mctx || EVP_DigestSignInit(mctx, nullptr, EVP_sha256(), nullptr, priv) != 1 ||
      EVP_DigestSign(mctx, der, &n, msg.data(), msg.size()) != 1)
    fail("ECDSA sign");
  EVP_MD_CTX_free(mctx);
  const unsigned char* p = der;
  ECDSA_SIG* sig = d2i_ECDSA_SIG(nullptr, &p, long(n));
  if (!sig) fail("d2i_ECDSA_SIG");
  const BIGNUM *r, *s;
  ECDSA_SIG_get0(sig, &r, &s);
  Sig64 out{};
  BN_bn2binpad(r, out.data(), 32);
  BN_bn2binpad(s, out.data() + 32, 32);
  ECDSA_SIG_free(sig);
  return out;
}

bool ecdsa_verify(EVP_PKEY* pub, const Bytes& msg, const Sig64& raw) {
  if (!pub) return false;
  ECDSA_SIG* sig = ECDSA_SIG_new();
  BIGNUM* r = BN_bin2bn(raw.data(), 32, nullptr);
  BIGNUM* s = BN_bin2bn(raw.data() + 32, 32, nullptr);
  if (!sig || !r || !s || ECDSA_SIG_set0(sig, r, s) != 1) fail("ECDSA_SIG");
  unsigned char* der = nullptr;
  int n = i2d_ECDSA_SIG(sig, &der);
  ECDSA_SIG_free(sig);
  if (n <= 0) fail("i2d_ECDSA_SIG");
  EVP_MD_CTX* mctx = EVP_MD_CTX_new();
  bool ok = mctx && EVP_DigestVerifyInit(mctx, nullptr, EVP_sha256(), nullptr, pub) == 1 &&
            EVP_DigestVerify(mctx, der, size_t(n), msg.data(), msg.size()) == 1;
  EVP_MD_CTX_free(mctx);
  OPENSSL_free(der);
  ERR_clear_error();
  return ok;
}

// ====================================================== wire formats ====
Bytes Beacon::serialize_full() const {
  Bytes b;
  b.reserve(kFullOverhead + m.size());
  put(b, pid.PID1);
  put(b, pid.PID2);
  put_u32(b, pid.ep);
  put(b, pid.X);
  put(b, K);
  put(b, sigma);
  put_u64(b, t);
  b.insert(b.end(), m.begin(), m.end());
  return b;
}

Bytes Beacon::serialize_cached() const {
  Bytes b;
  b.reserve(kCachedOverhead + m.size());
  put(b, Htag(pid));
  put(b, K);
  put(b, sigma);
  put_u64(b, t);
  b.insert(b.end(), m.begin(), m.end());
  return b;
}

std::optional<Beacon> Beacon::parse_full(const Bytes& w) {
  if (w.size() < kFullOverhead) return std::nullopt;
  Beacon b;
  const uint8_t* p = w.data();
  get(b.pid.PID1, p); p += 33;
  get(b.pid.PID2, p); p += 32;
  b.pid.ep = get_u32(p); p += 4;
  get(b.pid.X, p); p += 33;
  get(b.K, p); p += 33;
  get(b.sigma, p); p += 32;
  b.t = get_u64(p); p += 8;
  b.m.assign(p, w.data() + w.size());
  return b;
}

std::optional<CachedBeacon> CachedBeacon::parse(const Bytes& w) {
  if (w.size() < Beacon::kCachedOverhead) return std::nullopt;
  CachedBeacon b;
  const uint8_t* p = w.data();
  get(b.tag, p); p += 4;
  get(b.K, p); p += 33;
  get(b.sigma, p); p += 32;
  b.t = get_u64(p); p += 8;
  b.m.assign(p, w.data() + w.size());
  return b;
}

Bytes Crl::signed_bytes() const {
  Bytes b = {'C', 'R', 'L'};
  put_u32(b, ep);
  put_u32(b, version);
  put_u32(b, uint32_t(entries.size()));
  for (const auto& e : entries) put(b, e);
  return b;
}

Bytes reg_message(const B32& RID, const B33& X, uint32_t ep) {
  Bytes b = {'R', 'E', 'G'};
  put(b, RID);
  put(b, X);
  put_u32(b, ep);
  return b;
}

EVP_PKEY* RegistrationAuthority::lookup(const B32& RID) const {
  auto it = dir_.find(RID);
  return it == dir_.end() ? nullptr : it->second.get();
}

// =============================================================== TA ====
TA::TA(const RegistrationAuthority& ra) : ra_(ra) {
  Curve& C = Curve::get();
  s_ = C.rand_scalar();
  Ppub_ = C.mul_g(s_.get());
  Ppub_enc_ = C.enc(Ppub_.get());
  crl_key_ = EcdsaKeyPair::generate();
}

IssueResponse TA::make_response(const IssueRequest& req, const BIGNUM* r) {
  Curve& C = Curve::get();
  IssueResponse resp;
  Pt PID1 = C.mul_g(r);                          // PID1 = rP
  resp.pid.PID1 = C.enc(PID1.get());
  B33 rPpub = C.enc(C.mul(Ppub_.get(), r).get());  // r*Ppub
  B32 mask = H1(rPpub, resp.pid.PID1, req.ep);
  for (size_t i = 0; i < 32; ++i) resp.pid.PID2[i] = req.RID[i] ^ mask[i];
  resp.pid.ep = req.ep;
  resp.pid.X = req.X;
  BN hi = H2(resp.pid);
  resp.d = C.enc(C.add(r, C.mul(hi.get(), s_.get()).get()).get());  // d = r + h_i s
  records_[{req.RID, req.ep}] = Record{resp.pid.PID1, req.X, req.regSig};
  return resp;
}

std::optional<IssueResponse> TA::issue(const IssueRequest& req, std::string* why) {
  auto refuse = [&](const char* r) -> std::optional<IssueResponse> {
    if (why) *why = r;
    return std::nullopt;
  };
  Curve& C = Curve::get();
  if (!C.dec(req.X)) return refuse("invalid X");
  if (!ecdsa_verify(ra_.lookup(req.RID), reg_message(req.RID, req.X, req.ep), req.regSig))
    return refuse("bad registration signature");
  if (revoked_.count(req.RID)) return refuse("revoked");
  if (records_.count({req.RID, req.ep})) return refuse("already issued for this epoch");
  BN r = C.rand_scalar();
  return make_response(req, r.get());
}

IssueResponse TA::issue_with_r_unsafe(const IssueRequest& req, const BIGNUM* r) {
  return make_response(req, r);
}

TraceEvidence TA::trace(const Pseudonym& pid) const {
  Curve& C = Curve::get();
  TraceEvidence ev;
  auto PID1 = C.dec(pid.PID1);
  if (!PID1) throw std::invalid_argument("trace: bad PID1");
  ev.Z = C.enc(C.mul(PID1->get(), s_.get()).get());  // Z = s*PID1 = r*Ppub
  B32 mask = H1(ev.Z, pid.PID1, pid.ep);
  for (size_t i = 0; i < 32; ++i) ev.RID[i] = pid.PID2[i] ^ mask[i];
  // Chaum-Pedersen proof that log_P(Ppub) = log_PID1(Z).
  BN w = C.rand_scalar();
  ev.A1 = C.enc(C.mul_g(w.get()).get());
  ev.A2 = C.enc(C.mul(PID1->get(), w.get()).get());
  B33 P = C.enc(EC_GROUP_get0_generator(C.group()));
  BN c = H4({P, Ppub_enc_, pid.PID1, ev.Z, ev.A1, ev.A2});
  ev.z = C.enc(C.add(w.get(), C.mul(c.get(), s_.get()).get()).get());
  auto it = records_.find({ev.RID, pid.ep});
  if (it != records_.end()) ev.regSig = it->second.regSig;
  return ev;
}

void TA::revoke(const B32& RID) { revoked_.insert(RID); }

Crl TA::make_crl(uint32_t ep) {
  Crl crl;
  crl.ep = ep;
  crl.version = ++crl_version_;
  for (const auto& RID : revoked_) {
    auto it = records_.find({RID, ep});
    if (it != records_.end()) crl.entries.push_back(crl_entry(it->second.PID1));
  }
  crl.sig = ecdsa_sign(crl_key_.priv.get(), crl.signed_bytes());
  return crl;
}

bool judge_trace(const B33& Ppub_enc, const RegistrationAuthority& ra, const Pseudonym& pid,
                 const TraceEvidence& ev) {
  Curve& C = Curve::get();
  auto Ppub = C.dec(Ppub_enc), PID1 = C.dec(pid.PID1), Z = C.dec(ev.Z), A1 = C.dec(ev.A1),
       A2 = C.dec(ev.A2);
  if (!Ppub || !PID1 || !Z || !A1 || !A2) return false;
  bool ok = false;
  BN z = C.dec_range(ev.z, &ok);
  if (!ok) return false;
  B33 P = C.enc(EC_GROUP_get0_generator(C.group()));
  BN c = H4({P, Ppub_enc, pid.PID1, ev.Z, ev.A1, ev.A2});
  // zP = A1 + c*Ppub  and  z*PID1 = A2 + c*Z
  if (!C.eq(C.mul_g(z.get()).get(), C.add(A1->get(), C.mul(Ppub->get(), c.get()).get()).get()))
    return false;
  if (!C.eq(C.mul(PID1->get(), z.get()).get(), C.add(A2->get(), C.mul(Z->get(), c.get()).get()).get()))
    return false;
  B32 mask = H1(ev.Z, pid.PID1, pid.ep);
  B32 RID;
  for (size_t i = 0; i < 32; ++i) RID[i] = pid.PID2[i] ^ mask[i];
  if (RID != ev.RID) return false;
  return ecdsa_verify(ra.lookup(RID), reg_message(RID, pid.X, pid.ep), ev.regSig);
}

// ========================================================== Vehicle ====
Vehicle::Vehicle(const B32& RID, const B33& Ppub, EcdsaKeyPair lt) : RID_(RID), lt_(std::move(lt)) {
  auto p = Curve::get().dec(Ppub);
  if (!p) throw std::invalid_argument("bad Ppub");
  Ppub_ = std::move(*p);
}

IssueRequest Vehicle::request(uint32_t ep) {
  Curve& C = Curve::get();
  BN x = C.rand_scalar();
  B33 X = C.enc(C.mul_g(x.get()).get());
  IssueRequest req;
  req.RID = RID_;
  req.X = X;
  req.ep = ep;
  req.regSig = ecdsa_sign(lt_.priv.get(), reg_message(RID_, X, ep));
  pending_[ep] = {std::move(x), X};
  return req;
}

bool Vehicle::install(const IssueResponse& resp) {
  Curve& C = Curve::get();
  auto it = pending_.find(resp.pid.ep);
  if (it == pending_.end() || it->second.second != resp.pid.X) return false;
  auto PID1 = C.dec(resp.pid.PID1);
  bool ok = false;
  BN d = C.dec_range(resp.d, &ok);
  if (!PID1 || !ok) return false;
  BN hi = H2(resp.pid);
  // dP == PID1 + h_i*Ppub
  if (!C.eq(C.mul_g(d.get()).get(), C.add(PID1->get(), C.mul(Ppub_.get(), hi.get()).get()).get()))
    return false;
  Slot slot;
  slot.pid = resp.pid;
  slot.sk = C.add(it->second.first.get(), d.get());  // sk = x + d
  slots_[resp.pid.ep] = std::move(slot);
  pending_.erase(it);
  return true;
}

std::pair<BN, B33> Vehicle::make_nonce(const BIGNUM* sk) {
  B32 rho;
  check(RAND_bytes(rho.data(), int(rho.size())), "RAND_bytes");
  BN k = Hn(sk, ctr_++, rho);  // hedged: counter + fresh randomness
  B33 K = Curve::get().enc(Curve::get().mul_g(k.get()).get());
  return {std::move(k), K};
}

void Vehicle::precompute(uint32_t ep, size_t n) {
  Slot& s = slots_.at(ep);
  for (size_t i = 0; i < n; ++i) s.pool.push_back(make_nonce(s.sk.get()));
}

Beacon Vehicle::sign(uint32_t ep, const Bytes& m, uint64_t t) {
  Curve& C = Curve::get();
  Slot& s = slots_.at(ep);
  if (s.pool.empty()) s.pool.push_back(make_nonce(s.sk.get()));
  std::pair<BN, B33> kK = std::move(s.pool.back());
  s.pool.pop_back();  // each (k, K) is used exactly once
  Beacon b;
  b.m = m;
  b.pid = s.pid;
  b.K = kK.second;
  b.t = t;
  BN h = H3(m, s.pid, b.K, t);
  b.sigma = C.enc(C.add(kK.first.get(), C.mul(h.get(), s.sk.get()).get()).get());  // k + h sk
  return b;
}

// ========================================================= Verifier ====
const char* to_string(Result r) {
  switch (r) {
    case Result::Ok: return "ok";
    case Result::BadEncoding: return "bad encoding";
    case Result::BadScalar: return "bad scalar";
    case Result::Stale: return "stale";
    case Result::WrongEpoch: return "wrong epoch";
    case Result::Revoked: return "revoked";
    case Result::Replay: return "replay";
    case Result::UnknownTag: return "unknown tag";
    case Result::BadSignature: return "bad signature";
  }
  return "?";
}

Verifier::Verifier(const B33& Ppub, EVP_PKEY* crl_pub, VerifierConfig cfg)
    : crl_pub_(crl_pub), cfg_(cfg) {
  auto p = Curve::get().dec(Ppub);
  if (!p) throw std::invalid_argument("bad Ppub");
  Ppub_ = std::move(*p);
}

bool Verifier::install_crl(const Crl& crl) {
  if (!ecdsa_verify(crl_pub_, crl.signed_bytes(), crl.sig)) return false;
  auto v = crl_version_.find(crl.ep);
  if (v != crl_version_.end() && v->second >= crl.version) return false;  // no rollback
  crl_version_[crl.ep] = crl.version;
  crl_[crl.ep] = std::set<CrlEntry>(crl.entries.begin(), crl.entries.end());
  return true;
}

void Verifier::clear_caches() {
  pk_cache_.clear();
  seen_.clear();
}

static std::string replay_key(const Beacon& b) {
  std::string k(reinterpret_cast<const char*>(b.pid.PID1.data()), 33);
  k.append(reinterpret_cast<const char*>(b.K.data()), 33);
  return k;
}

Result Verifier::cheap_checks(const Beacon& b, uint64_t now) {
  // Ordered cheapest first (§4 Phase C); no elliptic-curve work here except
  // the point decoding of K (one square root).
  if (b.K[0] != 2 && b.K[0] != 3) return Result::BadEncoding;
  const uint64_t age = now > b.t ? now - b.t : b.t - now;
  if (age > cfg_.dt_us) return Result::Stale;
  const uint64_t start = uint64_t(b.pid.ep) * cfg_.epoch_len_us;
  const uint64_t end = start + cfg_.epoch_len_us;
  if (now + cfg_.dt_us < start || now >= end + cfg_.dt_us) return Result::WrongEpoch;
  auto c = crl_.find(b.pid.ep);
  if (c != crl_.end() && c->second.count(crl_entry(b.pid.PID1))) return Result::Revoked;
  if (seen_.count(replay_key(b))) return Result::Replay;
  bool ok = false;
  Curve::get().dec_range(b.sigma, &ok);
  if (!ok) return Result::BadScalar;
  return Result::Ok;
}

const EC_POINT* Verifier::public_key(const Pseudonym& pid, bool* ok) {
  *ok = false;
  Tag tag = Htag(pid);
  auto it = pk_cache_.find(tag);
  if (it != pk_cache_.end() && it->second.pid == pid) {
    *ok = true;
    return it->second.PK.get();
  }
  Curve& C = Curve::get();
  auto PID1 = C.dec(pid.PID1), X = C.dec(pid.X);
  if (!PID1 || !X) return nullptr;
  BN hi = H2(pid);
  // PK = X + PID1 + h_i*Ppub
  Pt PK = C.add(C.add(X->get(), PID1->get()).get(), C.mul(Ppub_.get(), hi.get()).get());
  Entry& e = pk_cache_[tag];  // a tag collision overwrites the older entry
  e.pid = pid;
  e.PK = std::move(PK);
  *ok = true;
  return e.PK.get();
}

bool Verifier::equation(const Beacon& b, const EC_POINT* PK, bool combined) {
  Curve& C = Curve::get();
  auto K = C.dec(b.K);
  if (!K) return false;
  BN sigma = C.dec(b.sigma);
  BN h = H3(b.m, b.pid, b.K, b.t);
  if (combined) {
    // sigma*P + (-h)*PK == K, one interleaved double-scalar multiplication
    BN negh = C.neg(h.get());
    return C.eq(C.mul2(sigma.get(), PK, negh.get()).get(), K->get());
  }
  // sigma*P == K + h*PK, two separate scalar multiplications
  return C.eq(C.mul_g(sigma.get()).get(), C.add(K->get(), C.mul(PK, h.get()).get()).get());
}

void Verifier::remember(const Beacon& b) {
  seen_[replay_key(b)] = b.t;
}

void Verifier::prune(uint64_t now) {
  if (seen_.size() < 4096) return;
  for (auto it = seen_.begin(); it != seen_.end();) {
    if (it->second + 2 * cfg_.dt_us < now) it = seen_.erase(it);
    else ++it;
  }
}

Result Verifier::verify(const Beacon& b, uint64_t now) {
  Result r = cheap_checks(b, now);
  if (r != Result::Ok) return r;
  bool ok = false;
  const EC_POINT* PK = public_key(b.pid, &ok);
  if (!ok) return Result::BadEncoding;
  if (!equation(b, PK)) return Result::BadSignature;
  remember(b);
  prune(now);
  return Result::Ok;
}

Result Verifier::verify_cached(const CachedBeacon& cb, uint64_t now) {
  auto b = expand(cb);
  return b ? verify(*b, now) : Result::UnknownTag;
}

std::optional<Beacon> Verifier::expand(const CachedBeacon& cb) const {
  auto it = pk_cache_.find(cb.tag);
  if (it == pk_cache_.end()) return std::nullopt;
  Beacon b;
  b.m = cb.m;
  b.pid = it->second.pid;
  b.K = cb.K;
  b.sigma = cb.sigma;
  b.t = cb.t;
  return b;
}

bool Verifier::batch_equation(const std::vector<const Beacon*>& bs, bool msm) {
  // (sum d_j sigma_j) P == sum d_j K_j + sum (d_j h_j) PK_j, random 80-bit d_j
  Curve& C = Curve::get();
  BN lhs = C.new_bn();
  BN_zero(lhs.get());
  std::vector<Pt> owned;
  std::vector<BN> owned_s;
  std::vector<const EC_POINT*> pts;
  std::vector<const BIGNUM*> scal;
  Pt rhs = C.new_pt();
  EC_POINT_set_to_infinity(C.group(), rhs.get());
  for (const Beacon* b : bs) {
    bool ok = false;
    const EC_POINT* PK = public_key(b->pid, &ok);
    auto K = C.dec(b->K);
    if (!ok || !K) return false;
    BN delta = C.rand_bits(80);
    BN sigma = C.dec(b->sigma);
    BN h = H3(b->m, b->pid, b->K, b->t);
    BN dh = C.mul(delta.get(), h.get());
    lhs = C.add(lhs.get(), C.mul(delta.get(), sigma.get()).get());
    if (msm) {
      // collect -d_j*K_j and -(d_j h_j)*PK_j; check lhs*P + sum(...) == O
      owned_s.push_back(C.neg(delta.get()));
      owned_s.push_back(C.neg(dh.get()));
      owned.push_back(std::move(*K));
      pts.push_back(owned.back().get());
      pts.push_back(PK);
      scal.push_back(owned_s[owned_s.size() - 2].get());
      scal.push_back(owned_s.back().get());
    } else {
      Pt term = C.add(C.mul(K->get(), delta.get()).get(), C.mul(PK, dh.get()).get());
      rhs = C.add(rhs.get(), term.get());
    }
  }
  if (msm) {
    Pt r = C.new_pt();
    if (EC_POINTs_mul(C.group(), r.get(), lhs.get(), pts.size(), pts.data(), scal.data(),
                      C.ctx()) != 1)
      return false;
    return C.is_inf(r.get());
  }
  return C.eq(C.mul_g(lhs.get()).get(), rhs.get());
}

bool Verifier::batch_verify(const std::vector<Beacon>& bs, uint64_t now, bool msm) {
  std::vector<const Beacon*> ptrs;
  for (const auto& b : bs) {
    if (cheap_checks(b, now) != Result::Ok) return false;
    ptrs.push_back(&b);
  }
  if (!batch_equation(ptrs, msm)) return false;
  for (const auto& b : bs) remember(b);
  prune(now);
  return true;
}

std::vector<size_t> Verifier::find_invalid(const std::vector<Beacon>& bs, uint64_t now) {
  std::vector<size_t> bad;
  // Recursive halving; small groups are checked one by one.
  std::vector<std::pair<size_t, size_t>> stack = {{0, bs.size()}};
  while (!stack.empty()) {
    auto [lo, hi] = stack.back();
    stack.pop_back();
    if (lo >= hi) continue;
    if (hi - lo <= 4) {
      for (size_t i = lo; i < hi; ++i) {
        bool ok = false;
        const EC_POINT* PK = public_key(bs[i].pid, &ok);
        if (cheap_checks(bs[i], now) != Result::Ok || !ok || !equation(bs[i], PK))
          bad.push_back(i);
      }
      continue;
    }
    std::vector<const Beacon*> ptrs;
    bool cheap_ok = true;
    for (size_t i = lo; i < hi; ++i) {
      cheap_ok = cheap_ok && cheap_checks(bs[i], now) == Result::Ok;
      ptrs.push_back(&bs[i]);
    }
    if (cheap_ok && batch_equation(ptrs, false)) continue;
    size_t mid = lo + (hi - lo) / 2;
    stack.push_back({mid, hi});
    stack.push_back({lo, mid});
  }
  std::sort(bad.begin(), bad.end());
  return bad;
}

}  // namespace cppa
