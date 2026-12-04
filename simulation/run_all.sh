#!/usr/bin/env bash
# Build and run all simulation scenarios, then summarise the results.
#
# Usage:  OMNETPP_ROOT=~/tools/omnetpp-6.5.0 ./run_all.sh [build|attacks|density|all|demo]
#   demo     opens the graphical simulator (Qtenv) on the Demo scenario
set -euo pipefail
cd "$(dirname "$0")"
OMNETPP_ROOT=${OMNETPP_ROOT:-$HOME/tools/omnetpp-6.5.0}
# setenv reads unset variables, so relax -u while sourcing it.
set +u
# shellcheck disable=SC1091
source "$OMNETPP_ROOT/setenv" -q
set -u

build() {
  # The CL-CPPA library is built by CMake in ../build.
  cmake -S .. -B ../build -DCMAKE_BUILD_TYPE=Release >/dev/null
  cmake --build ../build -j --target cppa >/dev/null
  opp_makemake -f -o cppa_sim -O out -I../src -L../build -lcppa -lcrypto >/dev/null
  make MODE=release -j"$(nproc)" >/dev/null
}

run_config() {
  opp_runall -j"$(nproc)" ./cppa_sim -u Cmdenv -c "$1" omnetpp.ini >/dev/null
}

case "${1:-all}" in
  build) build ;;
  demo) build; ./cppa_sim -u Qtenv -c Demo omnetpp.ini ;;
  attacks) build; run_config Attacks ;;
  density) build; run_config Density; run_config DensitySlowObu ;;
  all)
    build
    rm -f results/*.sca results/*.vec results/*.vci
    for c in Attacks Density DensitySlowObu; do echo "running $c"; run_config "$c"; done
    # OMNeT++ ships a Python venv with matplotlib; use it for the charts.
    py=${PYTHON:-python3}
    [ -x "$OMNETPP_ROOT/.venv/bin/python" ] && py=${PYTHON:-$OMNETPP_ROOT/.venv/bin/python}
    "$py" analyze_sim.py results ../results/simulation
    ;;
  *) echo "usage: $0 [build|attacks|density|all|demo]"; exit 2 ;;
esac
