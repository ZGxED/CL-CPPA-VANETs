#include "Medium.h"

#include <cmath>

Define_Module(Medium);

void Medium::initialize() {
  range_ = par("range").doubleValue();
  roadLength_ = par("roadLength").doubleValue();
  bitrate_ = par("bitrate").doubleValue();
  lossBase_ = par("lossBase").doubleValue();
  lossEdge_ = par("lossEdge").doubleValue();

  // Draw the road (circular road shown unrolled) on the network canvas.
  if (hasGUI()) {
    double scale = getParentModule()->par("displayScale").doubleValue();
    auto* road = new cRectangleFigure("road");
    road->setBounds(cFigure::Rectangle(0, 15 * scale, roadLength_ * scale, 36 * scale));
    road->setFilled(true);
    road->setFillColor(cFigure::Color("#d0d0d0"));
    road->setLineColor(cFigure::Color("#909090"));
    road->setZIndex(-1);
    getParentModule()->getCanvas()->addFigure(road);
  }
}

void Medium::registerNode(cModule* mod, RadioNode* node, bool receives) {
  Enter_Method_Silent();
  nodes_.push_back({mod, node, receives});
}

void Medium::transmit(cModule* from, const RadioNode* fromNode, cPacket* pkt) {
  Enter_Method_Silent();
  take(pkt);
  ++transmissions_;
  bytesOnAir_ += double(pkt->getByteLength());
  const double fx = fromNode->posX(), fy = fromNode->posY();
  const simtime_t txTime = double(pkt->getBitLength()) / bitrate_;
  for (const auto& n : nodes_) {
    if (n.mod == from || !n.receives) continue;
    double dx = std::fabs(n.node->posX() - fx);
    dx = std::min(dx, roadLength_ - dx);  // circular road
    const double dy = n.node->posY() - fy;
    const double d = std::sqrt(dx * dx + dy * dy);
    if (d > range_) continue;
    const double pLoss = lossBase_ + lossEdge_ * (d / range_) * (d / range_);
    if (uniform(0, 1) < pLoss) {
      ++lost_;
      continue;
    }
    ++delivered_;
    sendDirect(pkt->dup(), d / 299792458.0 + txTime, SIMTIME_ZERO, n.mod, "radioIn");
  }
  delete pkt;
}

void Medium::finish() {
  recordScalar("transmissions", transmissions_);
  recordScalar("deliveries", delivered_);
  recordScalar("radioLosses", lost_);
  recordScalar("bytesOnAir", bytesOnAir_);
}
