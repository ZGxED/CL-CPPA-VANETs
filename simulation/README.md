# OMNeT++ simulation (bonus, not started)

Plan (Implementation_Plan.md, Phase 7):

- Stack: OMNeT++ 6 + INET + Veins (IEEE 802.11p) + SUMO for mobility.
- Modules: `TA`, `RSU`, `Vehicle` with a `SecurityLayer` that either links the `cppa` library from `src/` or applies the measured delays from `results/bench.csv` via `scheduleAt`.
- Scenario: 20–200 vehicles, 10 Hz beacons, 300 s epochs.
- Metrics: end-to-end delay, packet delivery ratio, verification queue length, loss vs density, bytes per beacon, single vs batch verification, the burst at epoch boundaries, ECDSA baseline.
