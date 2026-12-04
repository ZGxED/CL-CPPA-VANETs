// Shared types for the CL-CPPA OMNeT++ simulation.
#pragma once

#include <omnetpp.h>

#include "cppa.hpp"

using namespace omnetpp;

// Ground truth of a transmitted beacon. Used ONLY for statistics: receivers
// decide with the real CL-CPPA verifier and never look at this field.
enum Truth {
  T_HONEST,       // normal beacon from a legitimate vehicle
  T_FORGED,       // self-made pseudonym, no TA partial key (forger)
  T_REPLAYED,     // overheard beacon re-broadcast later (replayer)
  T_MODIFIED,     // overheard beacon with altered content (modifier)
  T_SYBIL,        // legitimate vehicle using a pseudonym of another epoch
  T_MISBEHAVING,  // validly signed false hazard warning (insider)
  T_REVOKED,      // beacon of a vehicle after its revocation
  T_COUNT
};

inline const char* truthName(int t) {
  static const char* n[] = {"honest", "forged", "replayed", "modified", "sybil", "misbehaving", "revoked"};
  return t >= 0 && t < T_COUNT ? n[t] : "?";
}

constexpr int R_COUNT = 9;  // number of cppa::Result values
inline const char* resultName(int r) { return cppa::to_string(static_cast<cppa::Result>(r)); }

// A beacon on the air: the exact serialized bytes plus simulation metadata.
class BeaconPkt : public cPacket {
 public:
  cppa::Bytes wire;     // what a real receiver would get
  bool full = true;     // full (175 B overhead) or cached mode (77 B)
  int truth = T_HONEST; // statistics only
  simtime_t createdAt;  // for end-to-end delay
  int origin = -1;      // module id of the original signer (statistics only)

  explicit BeaconPkt(const char* name = nullptr) : cPacket(name) {}
  BeaconPkt(const BeaconPkt&) = default;
  BeaconPkt* dup() const override { return new BeaconPkt(*this); }
};

// Signed per-epoch revocation lists, broadcast by RSUs.
class CrlPkt : public cPacket {
 public:
  std::vector<cppa::Crl> crls;
  explicit CrlPkt(const char* name = nullptr) : cPacket(name) {}
  CrlPkt(const CrlPkt&) = default;
  CrlPkt* dup() const override { return new CrlPkt(*this); }
};

// Anything with a position on the road that the radio medium can reach.
class RadioNode {
 public:
  virtual ~RadioNode() = default;
  virtual double posX() const = 0;
  virtual double posY() const = 0;
};

inline uint64_t toMicros(simtime_t t) { return uint64_t(t.inUnit(SIMTIME_US)); }
