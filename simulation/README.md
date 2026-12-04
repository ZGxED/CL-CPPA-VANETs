# OMNeT++ simulation (bonus)

A vehicular network in OMNeT++ 6 in which **every signature, verification, trace, judge check and CRL uses the real CL-CPPA library** from `../src`. Receivers decide only with `cppa::Verifier`. Each beacon also carries a ground-truth label (honest, forged, …), which is used only to count the results.

## Model

| Module | Role |
|---|---|
| `Medium` | broadcast radio: 300 m range, 6 Mbit/s, loss grows with distance (1% → 21%), circular road |
| `Authority` | RA + TA back end: enrolment (one pseudonym per epoch), misbehaviour reports → trace → judge → revoke → signed CRLs |
| `Rsu` | re-broadcasts the latest signed CRLs every second; holds no secrets |
| `Vehicle` | moves on one of 4 lanes, sends 10 Hz beacons (a full one every 10, cached otherwise) and verifies every received beacon |

Verification is a single CPU queue per vehicle. Its service times are the benchmark medians (`results/bench.csv`): 54.6 µs cached, 115.7 µs first beacon, batch cost interpolated from the measured table. `cpuSlowdown` scales them for a hypothetical slower on-board unit.

Attacker roles (red in the GUI):

| Role | What it does |
|---|---|
| `forger` | self-made pseudonym without a TA partial key (Type I attempt) |
| `replayer` | re-broadcasts overheard beacons 0.1–2 s later |
| `modifier` | re-broadcasts overheard beacons 2 ms later with the event field changed |
| `sybil` | a registered vehicle that also signs under its next-epoch pseudonym, and asks the TA for a second pseudonym |
| `misbehaving` | validly signed false "ice on road" warning at t = 15 s; it is reported, traced, judged and revoked |

Simplifications: no MAC contention or collisions (no Veins/INET), straight-line mobility instead of SUMO, verification cost from a desktop CPU.

## Scenarios (`omnetpp.ini`)

- `Demo`: 25 cars and one attacker of each kind, for the GUI.
- `Attacks`: 60 cars, all attacks, 3 repetitions.
- `Density`: 20–200 cars, single vs batch verification, measured costs.
- `DensitySlowObu`: the same with a 30× slower CPU (an assumption, not a measurement).

## Run

Needs OMNeT++ 6 (tested with 6.5.0) and the library dependencies from the top-level README.

```bash
OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh all    # build, run everything, write ../results/simulation/
OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh demo   # GUI (needs WSLg or X11)
```

Results: [`../results/simulation/summary.md`](../results/simulation/summary.md) and the charts in the same folder.
