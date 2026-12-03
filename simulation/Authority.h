// Trusted Authority + Registration Authority (back end, wired to RSUs).
// Issuance happens before the simulation starts (bulk, offline). During the
// run the TA handles misbehaviour reports: trace -> judge check -> revoke ->
// signed CRLs to all RSUs.
#pragma once

#include "Common.h"

class Authority : public cSimpleModule {
 public:
  cppa::TA& ta() { return ta_; }
  cppa::RegistrationAuthority& ra() { return ra_; }
  simtime_t epochLen() const { return epochLen_; }
  uint32_t lastEpoch() const { return lastEpoch_; }

  void registerRsu(cModule* rsu);
  // A receiver reports a beacon it judged to be false (plausibility checks
  // are outside the scheme). Duplicate reports are ignored.
  void report(const cppa::Pseudonym& pid, int reporterId);
  bool isRevoked(const cppa::B32& rid) const { return revoked_.count(rid) != 0; }
  // Ground truth for statistics: which RID a module was registered with.
  void noteIdentity(const cppa::B32& rid, int moduleId) { owner_[rid] = moduleId; }

 protected:
  void initialize() override;
  void handleMessage(cMessage* msg) override;
  void finish() override;

 private:
  cppa::RegistrationAuthority ra_;
  cppa::TA ta_{ra_};
  simtime_t epochLen_, traceDelay_, backhaulDelay_;
  uint32_t lastEpoch_ = 0;
  std::vector<cModule*> rsus_;
  std::set<cppa::B33> reportedPid1_;
  std::set<cppa::B32> revoked_;
  std::map<cppa::B32, int> owner_;
  std::vector<std::pair<cppa::Pseudonym, simtime_t>> pending_;
  int traces_ = 0, tracesCorrect_ = 0, judgeAccepted_ = 0;
  cMessage* traceTimer_ = nullptr;
  simsignal_t reportToCrlSignal_;
};
