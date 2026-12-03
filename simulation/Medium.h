// Simplified broadcast radio: range-limited, with propagation and
// transmission delay and distance-dependent random loss. No MAC/collisions.
#pragma once

#include "Common.h"

class Medium : public cSimpleModule {
 public:
  void registerNode(cModule* mod, RadioNode* node, bool receives);
  // Broadcasts pkt from `from`; takes ownership of pkt.
  void transmit(cModule* from, const RadioNode* fromNode, cPacket* pkt);
  double roadLength() const { return roadLength_; }
  double range() const { return range_; }

 protected:
  void initialize() override;
  void handleMessage(cMessage*) override { throw cRuntimeError("Medium takes no messages"); }
  void finish() override;

 private:
  struct Node { cModule* mod; RadioNode* node; bool receives; };
  std::vector<Node> nodes_;
  double range_ = 300, roadLength_ = 2000, bitrate_ = 6e6, lossBase_ = 0.01, lossEdge_ = 0.2;
  long delivered_ = 0, lost_ = 0, transmissions_ = 0;
  double bytesOnAir_ = 0;
};
