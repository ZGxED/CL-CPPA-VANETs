// A vehicle: moves along the road, broadcasts beacons signed with the real
// CL-CPPA library, and verifies every received beacon with the real verifier.
// Verification is modelled as a single CPU queue whose service times are the
// benchmark medians (results/bench.csv), optionally scaled by cpuSlowdown.
//
// role = honest | forger | replayer | modifier | sybil | misbehaving
#include <algorithm>
#include <cstring>
#include <deque>
#include <sstream>

#include "Authority.h"
#include "Medium.h"

class Vehicle : public cSimpleModule, public RadioNode {
 public:
  double posX() const override {
    double x = x0_ + dir_ * speed_ * (simTime() - t0_).dbl();
    x = std::fmod(x, roadLen_);
    return x < 0 ? x + roadLen_ : x;
  }
  double posY() const override { return y_; }
  ~Vehicle() override;

 protected:
  int numInitStages() const override { return 2; }
  void initialize(int stage) override;
  void handleMessage(cMessage* msg) override;
  void finish() override;

 private:
  // --- sending
  void sendBeacon();
  cppa::Beacon makeForgedBeacon(uint32_t ep, const cppa::Bytes& m, uint64_t t);
  void transmit(BeaconPkt* pkt);
  cppa::Bytes payload(const char* event) const;
  uint32_t epochNow() const { return uint32_t(simTime() / epochLen_); }
  // --- receiving
  void onBeacon(BeaconPkt* pkt);
  void onCrl(CrlPkt* pkt);
  void tryStartService();
  void finishService();
  void decide(BeaconPkt* pkt, cppa::Result r);
  double singleCost(BeaconPkt* pkt) const;
  double batchCostPerBeacon(size_t n) const;
  void updateDisplay();

  std::string role_;
  Medium* medium_ = nullptr;
  Authority* authority_ = nullptr;
  double x0_ = 0, y_ = 0, speed_ = 0, roadLen_ = 0, scale_ = 1;
  int dir_ = 1;
  simtime_t t0_, epochLen_, beaconInterval_;
  int fullEvery_ = 10;
  cppa::B32 rid_{};
  std::unique_ptr<cppa::Vehicle> car_;
  std::unique_ptr<cppa::Verifier> verifier_;
  uint64_t sent_ = 0;
  uint32_t lastSentEp_ = UINT32_MAX;
  double sentBytes_ = 0;

  // verification CPU (all times in seconds)
  bool batchMode_ = false;
  size_t batchMax_ = 64;
  simtime_t batchWait_;
  double tCached_ = 0, tFirst_ = 0, tCheap_ = 0, tSign_ = 0, slowdown_ = 1;
  std::vector<std::pair<double, double>> batchTable_;  // n -> us per beacon
  std::deque<BeaconPkt*> queue_;
  std::vector<BeaconPkt*> inService_;
  bool serviceIsBatch_ = false;
  size_t forceSingle_ = 0;  // beacons to verify singly after a failed batch
  double busyTime_ = 0;

  // attacker state
  std::deque<std::pair<simtime_t, BeaconPkt*>> captured_;  // (replay time, copy)
  simtime_t replayMin_, replayMax_;
  double captureProb_ = 0.2;
  simtime_t misbehaveAt_;
  bool reportedOnce_ = false;

  cMessage* beaconTimer_ = nullptr;
  cMessage* cpuDone_ = nullptr;
  cMessage* batchTimer_ = nullptr;
  cMessage* replayTimer_ = nullptr;

  // statistics: rx_[truth][result]
  long rx_[T_COUNT][R_COUNT] = {};
  long unverifiable_ = 0, crlsInstalled_ = 0, sybilRefusedAtTa_ = 0, batches_ = 0, batchFallbacks_ = 0;
  simtime_t firstCrlAt_ = -1;
  simsignal_t e2eSignal_, procSignal_, queueSignal_, batchSizeSignal_;
};

Define_Module(Vehicle);

Vehicle::~Vehicle() {
  cancelAndDelete(beaconTimer_);
  cancelAndDelete(cpuDone_);
  cancelAndDelete(batchTimer_);
  cancelAndDelete(replayTimer_);
  for (auto* p : queue_) delete p;
  for (auto* p : inService_) delete p;
  for (auto& c : captured_) delete c.second;
}

void Vehicle::initialize(int stage) {
  if (stage == 0) {
    role_ = par("role").stdstringValue();
    medium_ = check_and_cast<Medium*>(getModuleByPath("^.medium"));
    authority_ = check_and_cast<Authority*>(getModuleByPath("^.authority"));
    scale_ = getParentModule()->par("displayScale").doubleValue();
    int lane = intuniform(0, 3);
    dir_ = lane < 2 ? 1 : -1;
    y_ = 20 + lane * 8;
    speed_ = par("speed").doubleValue();
    t0_ = simTime();
    beaconInterval_ = par("beaconInterval");
    fullEvery_ = par("fullEvery");
    batchMode_ = std::string(par("verifyMode").stringValue()) == "batch";
    batchMax_ = size_t(par("batchMax").intValue());
    batchWait_ = par("batchWait");
    slowdown_ = par("cpuSlowdown").doubleValue();
    tCached_ = par("tVerifyCachedUs").doubleValue() * 1e-6 * slowdown_;
    tFirst_ = par("tVerifyFirstUs").doubleValue() * 1e-6 * slowdown_;
    tCheap_ = par("tCheapUs").doubleValue() * 1e-6 * slowdown_;
    tSign_ = par("tSignUs").doubleValue() * 1e-6 * slowdown_;
    std::istringstream bt(par("batchTableUs").stdstringValue());
    std::string tok;
    while (bt >> tok) {
      auto c = tok.find(':');
      batchTable_.push_back({std::stod(tok.substr(0, c)), std::stod(tok.substr(c + 1))});
    }
    replayMin_ = par("replayDelayMin");
    replayMax_ = par("replayDelayMax");
    captureProb_ = par("captureProb").doubleValue();
    misbehaveAt_ = par("misbehaveAt");

    medium_->registerNode(this, this, true);
    e2eSignal_ = registerSignal("e2eDelay");
    procSignal_ = registerSignal("procDelay");
    queueSignal_ = registerSignal("queueLength");
    batchSizeSignal_ = registerSignal("batchSize");
    beaconTimer_ = new cMessage("beacon");
    cpuDone_ = new cMessage("cpuDone");
    batchTimer_ = new cMessage("batchWait");
    replayTimer_ = new cMessage("replay");
    return;
  }

  // stage 1: other modules are initialized now.
  roadLen_ = medium_->roadLength();
  x0_ = uniform(0, roadLen_);
  epochLen_ = authority_->epochLen();

  // Enrolment (offline, before driving): one pseudonym per epoch.
  verifier_ = std::make_unique<cppa::Verifier>(
      authority_->ta().Ppub(), authority_->ta().crl_pub(),
      cppa::VerifierConfig{toMicros(epochLen_), toMicros(par("deltaT"))});
  if (role_ != "forger") {
    std::snprintf(reinterpret_cast<char*>(rid_.data()), 32, "VIN-%s-%04d", role_.c_str(), getId());
    cppa::EcdsaKeyPair lt = cppa::EcdsaKeyPair::generate();
    authority_->ra().certify(rid_, lt.pub);
    authority_->noteIdentity(rid_, getId());
    car_ = std::make_unique<cppa::Vehicle>(rid_, authority_->ta().Ppub(), std::move(lt));
    for (uint32_t ep = 0; ep <= authority_->lastEpoch(); ++ep) {
      auto resp = authority_->ta().issue(car_->request(ep));
      if (!resp || !car_->install(*resp)) throw cRuntimeError("enrolment failed");
    }
    if (role_ == "sybil") {  // try to get a second pseudonym for epoch 0
      std::string why;
      if (!authority_->ta().issue(car_->request(0), &why)) {
        ++sybilRefusedAtTa_;
        EV_INFO << "TA refused extra pseudonym: " << why << "\n";
      }
    }
  }
  if (role_ != "replayer" && role_ != "modifier")
    scheduleAt(simTime() + uniform(0, beaconInterval_.dbl()), beaconTimer_);
  if (role_ == "replayer" || role_ == "modifier") scheduleAt(simTime() + 0.05, replayTimer_);

  const char* color = role_ == "honest" ? "#2060c0" : "red";
  getDisplayString().setTagArg("i", 1, color);
  updateDisplay();
}

cppa::Bytes Vehicle::payload(const char* event) const {
  char buf[96];
  std::snprintf(buf, sizeof buf, "pos=%.1f,%.1f;v=%.1f;dir=%d;evt=%s", posX(), posY(), speed_, dir_, event);
  cppa::Bytes m(buf, buf + std::strlen(buf));
  m.resize(64, ' ');  // fixed 64-byte payload, as in the benchmarks
  return m;
}

cppa::Beacon Vehicle::makeForgedBeacon(uint32_t ep, const cppa::Bytes& m, uint64_t t) {
  // Type I attempt: self-made pseudonym, the forger knows the discrete logs
  // of PID1 and X but never obtained a partial key from the TA.
  auto& C = cppa::Curve::get();
  cppa::BN a = C.rand_scalar(), b = C.rand_scalar(), k = C.rand_scalar();
  cppa::Beacon f;
  f.m = m;
  f.pid.PID1 = C.enc(C.mul_g(a.get()).get());
  for (auto& byte : f.pid.PID2) byte = uint8_t(intuniform(0, 255));
  f.pid.ep = ep;
  f.pid.X = C.enc(C.mul_g(b.get()).get());
  f.K = C.enc(C.mul_g(k.get()).get());
  f.t = t;
  cppa::BN h = cppa::H3(f.m, f.pid, f.K, f.t);
  f.sigma = C.enc(C.add(k.get(), C.mul(h.get(), C.add(a.get(), b.get()).get()).get()).get());
  return f;
}

void Vehicle::transmit(BeaconPkt* pkt) {
  pkt->setByteLength(int64_t(pkt->wire.size()));
  sentBytes_ += double(pkt->wire.size());
  medium_->transmit(this, this, pkt);
}

void Vehicle::sendBeacon() {
  const uint32_t ep = epochNow();
  const uint64_t t = toMicros(simTime());
  auto* pkt = new BeaconPkt("beacon");
  pkt->createdAt = simTime();
  pkt->origin = getId();

  if (role_ == "forger") {
    pkt->wire = makeForgedBeacon(ep, payload("HAZARD"), t).serialize_full();
    pkt->truth = T_FORGED;
  } else {
    bool misbehaving = role_ == "misbehaving" && simTime() >= misbehaveAt_ &&
                       simTime() < misbehaveAt_ + 1.0;
    cppa::Beacon b = car_->sign(ep, payload(misbehaving ? "ICE-ON-ROAD" : "none"), t);
    // Full beacon on the first beacon of an epoch and every fullEvery-th one.
    pkt->full = ep != lastSentEp_ || sent_ % uint64_t(fullEvery_) == 0;
    lastSentEp_ = ep;
    pkt->wire = pkt->full ? b.serialize_full() : b.serialize_cached();
    pkt->truth = authority_->isRevoked(rid_) ? T_REVOKED : misbehaving ? T_MISBEHAVING : T_HONEST;
  }
  ++sent_;
  transmit(pkt);

  if (role_ == "sybil" && ep + 1 <= authority_->lastEpoch()) {
    // Second identity: a valid pseudonym, but of the NEXT epoch.
    auto* s = new BeaconPkt("sybil");
    s->createdAt = simTime();
    s->origin = getId();
    s->truth = T_SYBIL;
    s->wire = car_->sign(ep + 1, payload("none"), t).serialize_full();
    transmit(s);
  }
}

void Vehicle::handleMessage(cMessage* msg) {
  if (msg == beaconTimer_) {
    sendBeacon();
    updateDisplay();
    scheduleAt(simTime() + beaconInterval_ + tSign_, beaconTimer_);
  } else if (msg == cpuDone_) {
    finishService();
  } else if (msg == batchTimer_) {
    tryStartService();
  } else if (msg == replayTimer_) {
    // Re-broadcast captured beacons whose replay time has come.
    while (!captured_.empty() && captured_.front().first <= simTime()) {
      BeaconPkt* p = captured_.front().second;
      captured_.pop_front();
      if (role_ == "modifier") {
        // Change the event field in the payload (last bytes of the message).
        const char* evt = "BRAKE!";
        size_t n = std::strlen(evt);
        std::memcpy(p->wire.data() + p->wire.size() - n - 4, evt, n);
        p->truth = T_MODIFIED;
      } else {
        p->truth = T_REPLAYED;
      }
      p->createdAt = simTime();
      transmit(p);
    }
    updateDisplay();
    scheduleAt(simTime() + 0.01, replayTimer_);
  } else if (auto* b = dynamic_cast<BeaconPkt*>(msg)) {
    onBeacon(b);
  } else if (auto* c = dynamic_cast<CrlPkt*>(msg)) {
    onCrl(c);
  } else {
    delete msg;
  }
}

void Vehicle::onBeacon(BeaconPkt* pkt) {
  if (role_ == "replayer" || role_ == "modifier") {
    // Attackers do not verify; they capture a fraction of what they hear.
    if (pkt->truth == T_HONEST && pkt->full && uniform(0, 1) < captureProb_) {
      simtime_t when = role_ == "modifier" ? simTime() + 0.002 : simTime() + uniform(replayMin_, replayMax_);
      auto pos = std::find_if(captured_.begin(), captured_.end(),
                              [&](const auto& c) { return c.first > when; });
      captured_.insert(pos, {when, pkt->dup()});
    }
    delete pkt;
    return;
  }
  queue_.push_back(pkt);
  emit(queueSignal_, long(queue_.size()));
  tryStartService();
}

void Vehicle::onCrl(CrlPkt* pkt) {
  for (const auto& crl : pkt->crls)
    if (verifier_->install_crl(crl)) {  // real ECDSA check under the TA's CRL key
      ++crlsInstalled_;
      if (firstCrlAt_ < 0) firstCrlAt_ = simTime();
    }
  busyTime_ += 55.4e-6 * slowdown_ * double(pkt->crls.size());  // measured ECDSA verify
  delete pkt;
}

double Vehicle::singleCost(BeaconPkt* pkt) const {
  if (!pkt->full) {
    auto cb = cppa::CachedBeacon::parse(pkt->wire);
    return cb && verifier_->has_tag(cb->tag) ? tCached_ : tCheap_;
  }
  auto b = cppa::Beacon::parse_full(pkt->wire);
  return b && verifier_->has_tag(cppa::Htag(b->pid)) ? tCached_ : tFirst_;
}

double Vehicle::batchCostPerBeacon(size_t n) const {
  // Piecewise-linear interpolation of the measured per-beacon batch cost.
  const auto& t = batchTable_;
  double us;
  if (double(n) <= t.front().first) us = t.front().second;  // below the smallest measured n: use it
  else if (double(n) >= t.back().first) us = t.back().second;
  else {
    size_t i = 1;
    while (t[i].first < double(n)) ++i;
    double f = (double(n) - t[i - 1].first) / (t[i].first - t[i - 1].first);
    us = t[i - 1].second + f * (t[i].second - t[i - 1].second);
  }
  if (n < 2) us = tCached_ * 1e6 / slowdown_;  // a "batch" of one is a single verification
  return us * 1e-6 * slowdown_;
}

void Vehicle::tryStartService() {
  if (cpuDone_->isScheduled() || queue_.empty()) return;
  double cost = 0;
  if (!batchMode_ || forceSingle_ > 0) {
    if (forceSingle_ > 0) --forceSingle_;
    inService_ = {queue_.front()};
    queue_.pop_front();
    serviceIsBatch_ = false;
    cost = singleCost(inService_[0]);
  } else {
    // Wait until batchMax beacons are queued or the oldest waited batchWait.
    simtime_t oldest = queue_.front()->getArrivalTime();
    if (queue_.size() < batchMax_ && simTime() < oldest + batchWait_) {
      if (!batchTimer_->isScheduled()) scheduleAt(oldest + batchWait_, batchTimer_);
      return;
    }
    if (batchTimer_->isScheduled()) cancelEvent(batchTimer_);
    size_t n = std::min(queue_.size(), batchMax_);
    inService_.assign(queue_.begin(), queue_.begin() + long(n));
    queue_.erase(queue_.begin(), queue_.begin() + long(n));
    serviceIsBatch_ = true;
    cost = double(n) * batchCostPerBeacon(n);
    for (auto* p : inService_)  // extra cost of computing an uncached PK
      if (p->full && singleCost(p) == tFirst_) cost += tFirst_ - tCached_;
    emit(batchSizeSignal_, long(n));
    ++batches_;
  }
  emit(queueSignal_, long(queue_.size()));
  busyTime_ += cost;
  scheduleAt(simTime() + cost, cpuDone_);
}

void Vehicle::finishService() {
  const uint64_t now = toMicros(simTime());
  if (!serviceIsBatch_) {
    BeaconPkt* p = inService_[0];
    inService_.clear();
    cppa::Result r;
    if (p->full) {
      auto b = cppa::Beacon::parse_full(p->wire);
      r = b ? verifier_->verify(*b, now) : cppa::Result::BadEncoding;
    } else {
      auto cb = cppa::CachedBeacon::parse(p->wire);
      r = cb ? verifier_->verify_cached(*cb, now) : cppa::Result::BadEncoding;
    }
    decide(p, r);
  } else {
    // Cheap checks individually, then one real batch verification.
    std::vector<cppa::Beacon> beacons;
    std::vector<BeaconPkt*> pkts;
    for (auto* p : inService_) {
      std::optional<cppa::Beacon> b;
      if (p->full) b = cppa::Beacon::parse_full(p->wire);
      else if (auto cb = cppa::CachedBeacon::parse(p->wire)) b = verifier_->expand(*cb);
      if (!b) { decide(p, p->full ? cppa::Result::BadEncoding : cppa::Result::UnknownTag); continue; }
      cppa::Result r = verifier_->cheap_checks(*b, now);
      if (r != cppa::Result::Ok) { decide(p, r); continue; }
      beacons.push_back(*b);
      pkts.push_back(p);
    }
    inService_.clear();
    if (!beacons.empty()) {
      if (verifier_->batch_verify(beacons, now, true)) {
        for (auto* p : pkts) decide(p, cppa::Result::Ok);
      } else {
        // Batch failed: verify this group one by one (put back at the front).
        ++batchFallbacks_;
        for (auto it = pkts.rbegin(); it != pkts.rend(); ++it) queue_.push_front(*it);
        forceSingle_ += pkts.size();
      }
    }
  }
  tryStartService();
}

void Vehicle::decide(BeaconPkt* p, cppa::Result r) {
  if (r == cppa::Result::UnknownTag) ++unverifiable_;
  rx_[p->truth][int(r)]++;
  emit(procSignal_, simTime() - p->getArrivalTime());
  if (r == cppa::Result::Ok && p->truth == T_HONEST) emit(e2eSignal_, simTime() - p->createdAt);
  if (r == cppa::Result::Ok && p->truth == T_MISBEHAVING && !reportedOnce_) {
    // Plausibility checks (outside the scheme) flag the false hazard: report it.
    auto b = p->full ? cppa::Beacon::parse_full(p->wire) : std::nullopt;
    if (!b) if (auto cb = cppa::CachedBeacon::parse(p->wire)) b = verifier_->expand(*cb);
    if (b) { authority_->report(b->pid, getId()); reportedOnce_ = true; }
  }
  if (hasGUI() && p->truth != T_HONEST && r != cppa::Result::Ok && uniform(0, 1) < 0.05)
    bubble((std::string("rejected ") + truthName(p->truth) + ": " + resultName(int(r))).c_str());
  delete p;
}

void Vehicle::updateDisplay() {
  if (!hasGUI()) return;
  getDisplayString().setTagArg("p", 0, posX() * scale_);
  getDisplayString().setTagArg("p", 1, posY() * scale_);
}

void Vehicle::finish() {
  for (int t = 0; t < T_COUNT; ++t)
    for (int r = 0; r < R_COUNT; ++r)
      if (rx_[t][r]) recordScalar((std::string("rx:") + truthName(t) + ":" + resultName(r)).c_str(), rx_[t][r]);
  recordScalar("beaconsSent", double(sent_));
  recordScalar("bytesSent", sentBytes_);
  recordScalar("cpuUtilization", busyTime_ / simTime().dbl());
  recordScalar("unverifiableCached", unverifiable_);
  recordScalar("crlsInstalled", crlsInstalled_);
  if (firstCrlAt_ >= 0) recordScalar("firstCrlAt", firstCrlAt_.dbl());
  recordScalar("sybilRefusedAtTa", sybilRefusedAtTa_);
  recordScalar("batches", batches_);
  recordScalar("batchFallbacks", batchFallbacks_);
  recordScalar("isAttacker", role_ == "honest" ? 0 : 1);
}
