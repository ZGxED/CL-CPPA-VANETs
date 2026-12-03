"""Check the operation-count model of docs/scheme.md §7 against measured timings.

Usage: python3 -I benchmarks/analyze.py results/bench.csv

Each protocol operation is predicted from the measured primitive costs using
the operation counts of the implementation, then compared with its own
measurement. Also prints batch-verification costs per beacon.
"""
import csv
import sys


def main(path):
    rows = {(r["operation"], int(r["n"])): float(r["median_us"])
            for r in csv.DictReader(open(path))}

    def g(name, n=1):
        return rows[(name, n)]

    Tf = g("Tm  scalar mult, fixed base (k*P)")
    Tv = g("Tm  scalar mult, variable base (k*Q)")
    Tmm = g("Tmm double mult a*P + b*Q (interleaved)")
    Ta = g("Ta  point addition")
    D = g("point decompression (33 B -> point)")
    E = g("point compression (point -> 33 B)")
    H3 = g("Th  H3 (SHA-512 mod q, 64-B payload)")
    H1 = g("Th  H1 (SHA-256)")
    Hn = g("Hn  nonce (HMAC-SHA-512)")
    M = g("mod-q multiplication")
    Es = g("ECDSA-P256 sign (OpenSSL)")
    Ev = g("ECDSA-P256 verify (OpenSSL)")

    # operation -> (formula text, predicted microseconds)
    model = {
        "vehicle: make request (x, X, regSig)":
            ("Tf + E + T_sig", Tf + E + Es),
        "TA: issue pseudonym (verify regSig, PID, d)":
            ("T_ver + D + Tf + Tv + 2E + 2Th", Ev + D + Tf + Tv + 2 * E + H1 + H3 + M),
        "vehicle: install (check dP, sk = x + d)":
            ("D + Tf + Tv + Ta + Th", D + Tf + Tv + Ta + H3),
        "offline: precompute one (k, K)":
            ("Hn + Tf + E", Hn + Tf + E),
        "online: sign beacon (H3 + 1 mod mult)":
            ("Th + mod mult", H3 + M),
        "verify, cached PK (full Phase C)":
            ("D + Tmm + Th", D + Tmm + H3),
        "verify, first beacon of a pseudonym (no PK cache)":
            ("3D + Tmm + Tv + 2Ta + 3Th", 3 * D + Tmm + Tv + 2 * Ta + 2 * H3 + H1),
        "TA: trace + DLEQ proof":
            ("D + 2Tv + Tf + 4E + 2Th", D + 2 * Tv + Tf + 4 * E + H1 + H3 + M),
        "judge: verify DLEQ + RID + regSig":
            ("5D + Tf + 3Tv + 2Ta + 2Th + T_ver", 5 * D + Tf + 3 * Tv + 2 * Ta + H3 + H1 + Ev),
    }
    print("| Operation | Model | Predicted (µs) | Measured (µs) | Diff |")
    print("|---|---|---|---|---|")
    for name, (text, pred) in model.items():
        m = g(name)
        print(f"| {name} | {text} | {pred:.1f} | {m:.1f} | {100 * (m - pred) / pred:+.0f}% |")

    print("\n| n | Weighted batch, separate mults (µs/beacon) | Batch, multi-scalar (µs/beacon) "
          "| Single, cached PK (µs/beacon) | Multi-scalar saving |")
    print("|---|---|---|---|---|")
    for n in (10, 25, 50, 100, 200):
        a = g("batch verify, n separate mults", n) / n
        b = g("batch verify, multi-scalar (EC_POINTs_mul)", n) / n
        c = g("n single verifications (cached PK)", n) / n
        print(f"| {n} | {a:.1f} | {b:.1f} | {c:.1f} | {100 * (1 - b / c):.0f}% |")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "results/bench.csv")
