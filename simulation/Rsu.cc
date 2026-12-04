// Roadside unit: receives signed CRLs from the TA over the backhaul and
// re-broadcasts the latest one periodically. Holds no secrets.
#include "Authority.h"
#include "Medium.h"

class Rsu : public cSimpleModule, public RadioNode {
 public:
  double posX() const override { return x_; }
  double posY() const override { return 0; }

 protected:
  int numInitStages() const override { return 2; }
  void initialize(int stage) override {
    if (stage == 0) return;  // stage 1: medium and authority are initialized
    medium_ = check_and_cast<Medium*>(getModuleByPath("^.medium"));
    int n = getParentModule()->par("numRsus");
    x_ = medium_->roadLength() * (getIndex() + 0.5) / n;
    medium_->registerNode(this, this, false);
    check_and_cast<Authority*>(getModuleByPath("^.authority"))->registerRsu(this);
    interval_ = par("crlInterval");
    timer_ = new cMessage("crlBroadcast");
    if (hasGUI()) {
      double s = getParentModule()->par("displayScale").doubleValue();
      getDisplayString().setTagArg("p", 0, x_ * s);
      getDisplayString().setTagArg("p", 1, 5 * s);
    }
  }
  void handleMessage(cMessage* msg) override {
    if (msg == timer_) {
      broadcast();
      scheduleAt(simTime() + interval_, timer_);
      return;
    }
    delete latest_;
    latest_ = check_and_cast<CrlPkt*>(msg);
    if (hasGUI()) bubble("new CRL");
    broadcast();
    if (!timer_->isScheduled()) scheduleAt(simTime() + interval_, timer_);
  }
  void finish() override { recordScalar("crlBroadcasts", sent_); }
  ~Rsu() override {
    cancelAndDelete(timer_);
    delete latest_;
  }

 private:
  void broadcast() {
    if (!latest_) return;
    ++sent_;
    medium_->transmit(this, this, latest_->dup());
  }
  Medium* medium_ = nullptr;
  double x_ = 0;
  simtime_t interval_;
  cMessage* timer_ = nullptr;
  CrlPkt* latest_ = nullptr;
  long sent_ = 0;
};

Define_Module(Rsu);
