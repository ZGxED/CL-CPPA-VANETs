// CL-CPPA v2: certificateless, pairing-free conditional privacy-preserving
// authentication for VANETs. Reference implementation on OpenSSL 3 (P-256).
//
// Specification: docs/scheme.md. Section numbers below refer to it.
#pragma once

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace cppa {

using Bytes = std::vector<uint8_t>;
using B32 = std::array<uint8_t, 32>;    // scalar or 32-byte string
using B33 = std::array<uint8_t, 33>;    // SEC1 compressed point
using Sig64 = std::array<uint8_t, 64>;  // ECDSA r || s
using Tag = std::array<uint8_t, 4>;     // pseudonym tag (cached mode)
using CrlEntry = std::array<uint8_t, 8>;

// ------------------------------------------------------------ RAII ----
struct BNDel { void operator()(BIGNUM* b) const { BN_clear_free(b); } };
struct PtDel { void operator()(EC_POINT* p) const { EC_POINT_free(p); } };
struct PKeyDel { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
using BN = std::unique_ptr<BIGNUM, BNDel>;
using Pt = std::unique_ptr<EC_POINT, PtDel>;
using PKey = std::shared_ptr<EVP_PKEY>;

// ------------------------------------------------- curve arithmetic ----
// P-256 group with helpers. All scalar arithmetic is mod q. Not thread-safe
// (one shared BN_CTX); the scheme's entities are single-threaded here.
class Curve {
 public:
  static Curve& get();
  const EC_GROUP* group() const { return g_; }
  const BIGNUM* order() const { return q_; }
  BN_CTX* ctx() const { return ctx_; }

  BN new_bn() const;
  Pt new_pt() const;
  BN copy(const BIGNUM* a) const;
  Pt copy(const EC_POINT* A) const;
  BN rand_scalar() const;            // uniform in [1, q-1]
  BN rand_bits(int bits) const;      // odd, < 2^bits (batch weights)
  BN add(const BIGNUM* a, const BIGNUM* b) const;
  BN sub(const BIGNUM* a, const BIGNUM* b) const;
  BN mul(const BIGNUM* a, const BIGNUM* b) const;
  BN neg(const BIGNUM* a) const;

  Pt mul_g(const BIGNUM* k) const;                    // k*P
  Pt mul(const EC_POINT* A, const BIGNUM* k) const;   // k*A
  Pt mul2(const BIGNUM* a, const EC_POINT* B, const BIGNUM* b) const;  // a*P + b*B
  Pt add(const EC_POINT* A, const EC_POINT* B) const;
  bool eq(const EC_POINT* A, const EC_POINT* B) const;
  bool is_inf(const EC_POINT* A) const;

  B33 enc(const EC_POINT* A) const;
  std::optional<Pt> dec(const B33& a) const;  // nullopt if off-curve/infinity
  B32 enc(const BIGNUM* a) const;
  BN dec(const B32& a) const;                 // no range check
  BN dec_range(const B32& a, bool* ok) const; // ok = 1 <= a < q

  Curve(const Curve&) = delete;
  Curve& operator=(const Curve&) = delete;

 private:
  Curve();
  ~Curve();
  EC_GROUP* g_;
  const BIGNUM* q_;
  BN_CTX* ctx_;
};

// --------------------------------------------------------- hashing ----
// Domain-separated hashing over fixed-width encodings (§2).
class Hasher {
 public:
  explicit Hasher(const char* tag);
  Hasher& raw(const uint8_t* p, size_t n);
  template <size_t N> Hasher& arr(const std::array<uint8_t, N>& a) { return raw(a.data(), N); }
  Hasher& u32(uint32_t v);
  Hasher& u64(uint64_t v);
  Hasher& lp(const Bytes& m);  // 4-byte length prefix + bytes
  B32 sha256() const;
  BN to_zq() const;            // SHA-512 mod q, never 0
 private:
  Bytes buf_;
};

struct Pseudonym {
  B33 PID1{};
  B32 PID2{};
  uint32_t ep = 0;
  B33 X{};
  bool operator==(const Pseudonym& o) const {
    return PID1 == o.PID1 && PID2 == o.PID2 && ep == o.ep && X == o.X;
  }
};

B32 H1(const B33& Z, const B33& PID1, uint32_t ep);
BN H2(const Pseudonym& pid);
BN H3(const Bytes& m, const Pseudonym& pid, const B33& K, uint64_t t);
BN H4(const std::vector<B33>& points);
Tag Htag(const Pseudonym& pid);
BN Hn(const BIGNUM* sk, uint64_t ctr, const B32& rho);
CrlEntry crl_entry(const B33& PID1);

// ----------------------------------------------- ECDSA (long-term) ----
// Real ECDSA-P256-SHA256 via OpenSSL EVP. Used for the vehicle's
// registration signature (regSig) and the TA's CRL signature.
struct EcdsaKeyPair {
  PKey priv;
  PKey pub;  // public-only copy
  static EcdsaKeyPair generate();
};
Sig64 ecdsa_sign(EVP_PKEY* priv, const Bytes& msg);
bool ecdsa_verify(EVP_PKEY* pub, const Bytes& msg, const Sig64& sig);

// ---------------------------------------------------- wire formats ----
struct Beacon {
  Bytes m;
  Pseudonym pid;
  B33 K{};
  B32 sigma{};
  uint64_t t = 0;  // microseconds

  static constexpr size_t kFullOverhead = 33 + 32 + 4 + 33 + 33 + 32 + 8;  // 175
  static constexpr size_t kCachedOverhead = 4 + 33 + 32 + 8;               // 77
  Bytes serialize_full() const;    // PID1|PID2|ep|X|K|sigma|t|m
  Bytes serialize_cached() const;  // tag|K|sigma|t|m
  static std::optional<Beacon> parse_full(const Bytes& wire);
};

struct CachedBeacon {
  Tag tag{};
  B33 K{};
  B32 sigma{};
  uint64_t t = 0;
  Bytes m;
  static std::optional<CachedBeacon> parse(const Bytes& wire);
};

struct IssueRequest {
  B32 RID{};
  B33 X{};
  uint32_t ep = 0;
  Sig64 regSig{};
  static constexpr size_t kSize = 32 + 33 + 4 + 64;  // 133
};

struct IssueResponse {
  Pseudonym pid;
  B32 d{};
  static constexpr size_t kSize = 33 + 32 + 4 + 32;  // 101
};

struct Crl {
  uint32_t ep = 0;
  uint32_t version = 0;
  std::vector<CrlEntry> entries;
  Sig64 sig{};
  Bytes signed_bytes() const;
  size_t wire_size() const { return 4 + 4 + 4 + 64 + 8 * entries.size(); }
};

struct TraceEvidence {
  B32 RID{};
  B33 Z{}, A1{}, A2{};
  B32 z{};
  Sig64 regSig{};  // stored at issuance
  static constexpr size_t kProofSize = 33 + 33 + 33 + 32;  // 131
};

Bytes reg_message(const B32& RID, const B33& X, uint32_t ep);

// ------------------------------------------------------------- RA ----
// Registration Authority: certifies RID -> long-term public key. Modelled
// as a trusted directory (certificate parsing is outside the scheme).
class RegistrationAuthority {
 public:
  void certify(const B32& RID, PKey lpk) { dir_[RID] = std::move(lpk); }
  EVP_PKEY* lookup(const B32& RID) const;
 private:
  std::map<B32, PKey> dir_;
};

// ------------------------------------------------------------- TA ----
class TA {
 public:
  explicit TA(const RegistrationAuthority& ra);
  const B33& Ppub() const { return Ppub_enc_; }
  EVP_PKEY* crl_pub() const { return crl_key_.pub.get(); }

  // Phase A. Returns nullopt (and a reason) when the request is refused.
  std::optional<IssueResponse> issue(const IssueRequest& req, std::string* why = nullptr);
  // Phase D.
  TraceEvidence trace(const Pseudonym& pid) const;
  // Phase E.
  void revoke(const B32& RID);
  Crl make_crl(uint32_t ep);

  // Attack demos only: issue with a caller-chosen r, ignoring policy; read s.
  IssueResponse issue_with_r_unsafe(const IssueRequest& req, const BIGNUM* r);
  const BIGNUM* master_key_for_demo() const { return s_.get(); }

 private:
  struct Record { B33 PID1; B33 X; Sig64 regSig; };
  IssueResponse make_response(const IssueRequest& req, const BIGNUM* r);
  const RegistrationAuthority& ra_;
  BN s_;
  Pt Ppub_;
  B33 Ppub_enc_{};
  EcdsaKeyPair crl_key_;
  std::map<std::pair<B32, uint32_t>, Record> records_;
  std::set<B32> revoked_;
  uint32_t crl_version_ = 0;
};

// Judge: checks a tracing result end to end (§4 Phase D).
bool judge_trace(const B33& Ppub, const RegistrationAuthority& ra, const Pseudonym& pid,
                 const TraceEvidence& ev);

// -------------------------------------------------------- Vehicle ----
class Vehicle {
 public:
  Vehicle(const B32& RID, const B33& Ppub, EcdsaKeyPair lt);
  const B32& RID() const { return RID_; }
  EVP_PKEY* lt_pub() const { return lt_.pub.get(); }

  IssueRequest request(uint32_t ep);         // makes a fresh x for ep
  bool install(const IssueResponse& resp);   // checks dP = PID1 + h_i*Ppub
  void precompute(uint32_t ep, size_t n);    // (k, K) pool, Phase B offline
  Beacon sign(uint32_t ep, const Bytes& m, uint64_t t);  // Phase B online
  const Pseudonym& pseudonym(uint32_t ep) const { return slots_.at(ep).pid; }
  size_t pool_size(uint32_t ep) const { return slots_.at(ep).pool.size(); }
  const BIGNUM* sk_for_demo(uint32_t ep) const { return slots_.at(ep).sk.get(); }

 private:
  struct Slot {
    Pseudonym pid;
    BN sk;
    std::vector<std::pair<BN, B33>> pool;
  };
  std::pair<BN, B33> make_nonce(const BIGNUM* sk);
  B32 RID_;
  Pt Ppub_;
  EcdsaKeyPair lt_;
  uint64_t ctr_ = 0;
  std::map<uint32_t, std::pair<BN, B33>> pending_;  // ep -> (x, X)
  std::map<uint32_t, Slot> slots_;
};

// ------------------------------------------------------- Verifier ----
enum class Result {
  Ok, BadEncoding, BadScalar, Stale, WrongEpoch, Revoked, Replay, UnknownTag, BadSignature
};
const char* to_string(Result r);

struct VerifierConfig {
  uint64_t epoch_len_us = 300ull * 1000000;  // L = 300 s
  uint64_t dt_us = 1000000;                  // delta t = 1 s
};

class Verifier {
 public:
  Verifier(const B33& Ppub, EVP_PKEY* crl_pub, VerifierConfig cfg = {});

  Result verify(const Beacon& b, uint64_t now);              // Phase C
  Result verify_cached(const CachedBeacon& b, uint64_t now); // cached mode
  // Batch verification of beacons that pass the cheap checks. msm = use one
  // multi-scalar multiplication (EC_POINTs_mul) instead of n separate ones.
  bool batch_verify(const std::vector<Beacon>& bs, uint64_t now, bool msm = false);
  // Indices of beacons whose signature is invalid (binary splitting).
  std::vector<size_t> find_invalid(const std::vector<Beacon>& bs, uint64_t now);

  bool install_crl(const Crl& crl);
  void clear_caches();
  void clear_replay_cache() { seen_.clear(); }
  bool has_tag(const Tag& t) const { return pk_cache_.count(t) != 0; }
  // Rebuild the full beacon from a cached-mode one (nullopt if tag unknown).
  std::optional<Beacon> expand(const CachedBeacon& cb) const;
  size_t pk_cache_size() const { return pk_cache_.size(); }

  // Building blocks, public for benchmarks.
  Result cheap_checks(const Beacon& b, uint64_t now);
  const EC_POINT* public_key(const Pseudonym& pid, bool* ok);  // cached PK
  bool equation(const Beacon& b, const EC_POINT* PK, bool combined = true);

 private:
  bool batch_equation(const std::vector<const Beacon*>& bs, bool msm);
  void remember(const Beacon& b);
  void prune(uint64_t now);
  Pt Ppub_;
  EVP_PKEY* crl_pub_;
  VerifierConfig cfg_;
  struct Entry { Pseudonym pid; Pt PK; };
  std::map<Tag, Entry> pk_cache_;
  std::unordered_map<std::string, uint64_t> seen_;  // (PID1||K) -> t
  std::map<uint32_t, std::set<CrlEntry>> crl_;
  std::map<uint32_t, uint32_t> crl_version_;
};

}  // namespace cppa
