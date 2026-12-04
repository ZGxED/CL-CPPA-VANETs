#include "Authority.h"

Define_Module(Authority);

void Authority::initialize() {
  epochLen_ = par("epochLen");
  traceDelay_ = par("traceDelay");
  backhaulDelay_ = par("backhaulDelay");
  lastEpoch_ = uint32_t(par("horizon").doubleValue() / epochLen_.dbl()) + 1;
  traceTimer_ = new cMessage("trace");
  reportToCrlSignal_ = registerSignal("reportToCrl");
}

void Authority::registerRsu(cModule* rsu) {
  Enter_Method_Silent();
  rsus_.push_back(rsu);
}

void Authority::report(const cppa::Pseudonym& pid, int reporterId) {
  Enter_Method("report");
  if (!reportedPid1_.insert(pid.PID1).second) return;  // already reported
  EV_INFO << "TA: misbehaviour report from module " << reporterId << "\n";
  pending_.push_back({pid, simTime()});
  if (!traceTimer_->isScheduled()) scheduleAt(simTime() + traceDelay_, traceTimer_);
}

void Authority::handleMessage(cMessage* msg) {
  ASSERT(msg == traceTimer_);
  // Phase D + E with the real library: trace, let a judge check the evidence,
  // revoke, and send signed CRLs for the current and all future epochs.
  for (auto& [pid, reportedAt] : pending_) {
    cppa::TraceEvidence ev = ta_.trace(pid);
    ++traces_;
    bool judge = cppa::judge_trace(ta_.Ppub(), ra_, pid, ev);
    if (judge) ++judgeAccepted_;
    auto it = owner_.find(ev.RID);
    if (it != owner_.end()) {
      ++tracesCorrect_;
      EV_INFO << "TA: traced pseudonym to module " << it->second << " ("
              << getSimulation()->getModule(it->second)->getFullPath() << "), judge "
              << (judge ? "accepts" : "REJECTS") << " the evidence\n";
      if (hasGUI()) getSimulation()->getModule(it->second)->bubble("TRACED + REVOKED");
    }
    ta_.revoke(ev.RID);
    revoked_.insert(ev.RID);
    emit(reportToCrlSignal_, simTime() - reportedAt);
  }
  pending_.clear();
  auto* pkt = new CrlPkt("CRL");
  uint32_t now = uint32_t(simTime() / epochLen_);
  int64_t bytes = 0;
  for (uint32_t ep = now; ep <= lastEpoch_; ++ep) {
    pkt->crls.push_back(ta_.make_crl(ep));
    bytes += int64_t(pkt->crls.back().wire_size());
  }
  pkt->setByteLength(bytes);
  for (cModule* rsu : rsus_) sendDirect(pkt->dup(), backhaulDelay_, SIMTIME_ZERO, rsu, "backhaulIn");
  delete pkt;
}

void Authority::finish() {
  recordScalar("traces", traces_);
  recordScalar("tracesCorrect", tracesCorrect_);
  recordScalar("judgeAccepted", judgeAccepted_);
  recordScalar("revokedVehicles", double(revoked_.size()));
  cancelAndDelete(traceTimer_);
  traceTimer_ = nullptr;
}
