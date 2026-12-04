"""Summarise OMNeT++ results of the CL-CPPA simulation.

Usage: python analyze_sim.py [results_dir] [out_dir]
Reads the .sca files written by run_all.sh and writes summary.md (tables)
and, if matplotlib is installed, PNG charts into out_dir.
"""
import collections
import glob
import os
import shlex
import statistics
import sys


def read_sca(path):
    """Returns (attrs, itervars, scalars) where scalars = [(module, name, value)]."""
    attrs, itervars, scalars = {}, {}, []
    with open(path) as f:
        for line in f:
            if not line.strip():
                continue
            parts = shlex.split(line)
            if parts[0] == "attr":
                attrs[parts[1]] = parts[2]
            elif parts[0] == "itervar":
                itervars[parts[1]] = parts[2]
            elif parts[0] == "scalar":
                scalars.append((parts[1], parts[2], float(parts[3])))
    return attrs, itervars, scalars


def runs(results_dir, config):
    for path in sorted(glob.glob(os.path.join(results_dir, f"{config}-*.sca"))):
        yield read_sca(path)


def is_honest(module):
    return ".vehicle[" in module


RESULT_ORDER = ["ok", "bad signature", "replay", "stale", "wrong epoch", "revoked",
                "unknown tag", "bad encoding", "bad scalar"]
TRUTH_ORDER = ["honest", "forged", "replayed", "modified", "sybil", "misbehaving", "revoked"]


def attacks(results_dir, out):
    counts = collections.defaultdict(lambda: collections.Counter())
    auth = collections.defaultdict(list)
    n_runs = 0
    for _, _, scalars in runs(results_dir, "Attacks"):
        n_runs += 1
        for module, name, value in scalars:
            if name.startswith("rx:") and is_honest(module):
                _, truth, result = name.split(":", 2)
                counts[truth][result] += value
            if module.endswith(".authority"):
                auth[name].append(value)
            if name == "sybilRefusedAtTa":
                auth["sybilRefusedAtTa"].append(value)
    if not n_runs:
        return None
    lines = [f"### Attacks: what honest receivers decided ({n_runs} runs, summed)", "",
             "Each row is the true kind of beacon (known to the simulation only); the columns are the "
             "decisions of the real CL-CPPA verifier in every honest vehicle.", "",
             "| Beacon kind | received | " + " | ".join(RESULT_ORDER) + " | accepted % |",
             "|---|---|" + "---|" * len(RESULT_ORDER) + "---|"]
    for truth in TRUTH_ORDER:
        c = counts.get(truth)
        if not c:
            continue
        total = sum(c.values())
        cells = [f"{int(c.get(r, 0))}" for r in RESULT_ORDER]
        lines.append(f"| {truth} | {int(total)} | " + " | ".join(cells) +
                     f" | {100 * c.get('ok', 0) / total:.2f}% |")
    lines += ["", "TA (sum over runs): " + ", ".join(
        f"{k} = {int(sum(v))}" for k, v in sorted(auth.items())), ""]
    out["attacks"] = counts
    return "\n".join(lines)


def density(results_dir, config, out):
    rows = collections.defaultdict(lambda: collections.defaultdict(list))
    for attrs, itervars, scalars in runs(results_dir, config):
        key = (int(itervars["n"]), itervars["mode"].strip('"'))
        per = collections.defaultdict(list)
        rx_ok = rx_total = unknown = 0
        for module, name, value in scalars:
            if not is_honest(module):
                continue
            if name in ("cpuUtilization", "e2eDelay:mean", "e2eDelay:max", "queueLength:max",
                        "queueLength:timeavg", "procDelay:mean", "bytesSent", "beaconsSent"):
                per[name].append(value)
            if name.startswith("rx:honest:"):
                rx_total += value
                if name == "rx:honest:ok":
                    rx_ok += value
                if name == "rx:honest:unknown tag":
                    unknown += value
        r = rows[key]
        r["cpu_mean"].append(statistics.mean(per["cpuUtilization"]))
        r["cpu_max"].append(max(per["cpuUtilization"]))
        r["e2e_ms"].append(1000 * statistics.mean(per["e2eDelay:mean"]))
        r["e2e_max_ms"].append(1000 * max(per["e2eDelay:max"]))
        r["queue_max"].append(max(per["queueLength:max"]))
        r["accepted"].append(100 * rx_ok / rx_total if rx_total else 0)
        r["unknown_tag"].append(100 * unknown / rx_total if rx_total else 0)
        r["bytes_per_beacon"].append(sum(per["bytesSent"]) / sum(per["beaconsSent"]))
    if not rows:
        return None
    lines = [f"### {config}: load and delay vs number of vehicles (mean over repetitions)", "",
             "| vehicles | mode | CPU mean % | CPU max % | e2e delay mean (ms) | e2e max (ms) | max queue | "
             "honest accepted % | no-cache % | bytes/beacon |",
             "|---|---|---|---|---|---|---|---|---|---|"]
    table = {}
    for (n, mode) in sorted(rows):
        r = {k: statistics.mean(v) for k, v in rows[(n, mode)].items()}
        table[(n, mode)] = r
        lines.append(f"| {n} | {mode} | {100 * r['cpu_mean']:.2f} | {100 * r['cpu_max']:.2f} | "
                     f"{r['e2e_ms']:.3f} | {r['e2e_max_ms']:.2f} | {r['queue_max']:.0f} | "
                     f"{r['accepted']:.2f} | {r['unknown_tag']:.2f} | {r['bytes_per_beacon']:.1f} |")
    out[config] = table
    return "\n".join(lines) + "\n"


def charts(out, out_dir):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return ["(matplotlib not installed: no charts)"]
    made = []
    if "attacks" in out:
        counts = out["attacks"]
        truths = [t for t in TRUTH_ORDER if t in counts]
        fig, ax = plt.subplots(figsize=(10, 4.5))
        bottom = [0.0] * len(truths)
        for res in RESULT_ORDER:
            vals = []
            for t in truths:
                tot = sum(counts[t].values())
                vals.append(100 * counts[t].get(res, 0) / tot)
            if any(vals):
                ax.bar(truths, vals, bottom=bottom, label=res)
                bottom = [b + v for b, v in zip(bottom, vals)]
        ax.set_ylabel("% of received beacons")
        ax.set_title("Decision of the real CL-CPPA verifier by beacon kind")
        ax.legend(fontsize=8, loc="upper left", bbox_to_anchor=(1.01, 1), title="verifier decision")
        fig.tight_layout()
        p = os.path.join(out_dir, "attacks.png")
        fig.savefig(p, dpi=150)
        made.append(p)
    for config in ("Density", "DensitySlowObu"):
        if config not in out:
            continue
        table = out[config]
        fig, axes = plt.subplots(1, 2, figsize=(10, 4))
        for mode in ("single", "batch"):
            ns = sorted(n for (n, m) in table if m == mode)
            axes[0].plot(ns, [100 * table[(n, mode)]["cpu_mean"] for n in ns], marker="o", label=mode)
            axes[1].plot(ns, [table[(n, mode)]["e2e_ms"] for n in ns], marker="o", label=mode)
        axes[0].set_xlabel("vehicles on the road")
        axes[0].set_ylabel("mean verification CPU load (%)")
        axes[1].set_xlabel("vehicles on the road")
        axes[1].set_ylabel("mean end-to-end delay (ms)")
        for a in axes:
            a.legend()
            a.grid(alpha=0.3)
        title = "Desktop CPU (measured costs)" if config == "Density" else \
            "Hypothetical OBU, 30x slower (assumption)"
        fig.suptitle(title)
        fig.tight_layout()
        p = os.path.join(out_dir, f"{config.lower()}.png")
        fig.savefig(p, dpi=150)
        made.append(p)
    return made


def main():
    results_dir = sys.argv[1] if len(sys.argv) > 1 else "results"
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "../results/simulation"
    os.makedirs(out_dir, exist_ok=True)
    out = {}
    parts = ["# Simulation results", "",
             "Generated by `simulation/analyze_sim.py` from the OMNeT++ result files.", ""]
    for section in (attacks(results_dir, out), density(results_dir, "Density", out),
                    density(results_dir, "DensitySlowObu", out)):
        if section:
            parts.append(section)
    made = charts(out, out_dir)
    parts += ["", "Charts: " + ", ".join(os.path.basename(m) for m in made)]
    with open(os.path.join(out_dir, "summary.md"), "w") as f:
        f.write("\n".join(parts) + "\n")
    print("\n".join(parts))


if __name__ == "__main__":
    main()
