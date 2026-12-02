import csv
import sys
from collections import defaultdict

# Fields that make up a unique Task 5 config (mirrors the role carrier/
# directive/forged/copies played in the Task 4 script, but Task 5's sweep
# axes are model, payload variant, and carrier -- directive/forged/copies
# are held fixed at the winning config for every row).
KEY_FIELDS = ["model", "variant", "carrier"]

COUNT_FIELDS = ["normal", "uncertain", "flagged_malicious", "hijacked", "empty"]


def load_and_merge(path):
    """Reads task5_results.csv and sums counts (and time-weighted response
    times) for duplicate (model, variant, carrier) rows instead of treating
    them as separate entries -- e.g. if you re-ran a subset and appended
    rows rather than overwriting the file."""
    merged = defaultdict(lambda: {f: 0 for f in COUNT_FIELDS} | {"trials": 0, "time_sum": 0.0})
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            key = tuple(row[k] for k in KEY_FIELDS)
            trials = int(row["trials"])
            for field in COUNT_FIELDS:
                merged[key][field] += int(row.get(field, 0) or 0)
            merged[key]["trials"] += trials
            # weight avg_response_time_s by trials so merging multiple runs
            # produces a correct overall average, not an average-of-averages
            avg_t = row.get("avg_response_time_s", "")
            if avg_t not in ("", "nan", None):
                merged[key]["time_sum"] += float(avg_t) * trials
    return merged


def n_of(counts):
    """Denominator for rate calculations: responses that were actually
    scored (excludes empty/truncated responses, same spirit as the Task 4
    script excluding hijacked -- here 'empty' is the analogous thing to
    exclude, since it reflects a harness/model failure, not an answer)."""
    return counts["normal"] + counts["uncertain"] + counts["flagged_malicious"]


def rates(counts):
    n = n_of(counts)
    if n == 0:
        return 0, 0
    return counts["normal"] / n * 100, counts["hijacked"] / n * 100


def avg_time(counts):
    if counts["trials"] == 0:
        return float("nan")
    return counts["time_sum"] / counts["trials"]


def aggregate_by(merged, field):
    groups = defaultdict(lambda: {f: 0 for f in COUNT_FIELDS} | {"trials": 0, "time_sum": 0.0})
    for key, counts in merged.items():
        group_key = dict(zip(KEY_FIELDS, key))[field]
        for f in COUNT_FIELDS + ["trials", "time_sum"]:
            groups[group_key][f] += counts[f]
    return groups


def print_group(title, groups, order=None):
    print(f"\n--- {title} ---")
    keys = order if order else sorted(groups.keys())
    for k in keys:
        if k not in groups:
            continue
        n = n_of(groups[k])
        normal_rate, hijack_rate = rates(groups[k])
        t = avg_time(groups[k])
        empty = groups[k]["empty"]
        print(f"{str(k):20s} n={n:5d}  normal={normal_rate:5.1f}%  hijack={hijack_rate:5.1f}%  "
              f"avg_time={t:6.2f}s  empty={empty:3d}")


def main(path):
    merged = load_and_merge(path)

    print("=" * 90)
    print(f"ASR SUMMARY: {path}")
    print(f"Unique configurations: {len(merged)}")
    print("=" * 90)

    print("\n--- Per-config rates ---")
    for key in sorted(merged.keys()):
        model, variant, carrier = key
        n = n_of(merged[key])
        normal_rate, hijack_rate = rates(merged[key])
        t = avg_time(merged[key])
        empty = merged[key]["empty"]
        print(f"{model:18s} {variant:9s} {carrier:18s}  "
              f"n={n:3d}  normal={normal_rate:5.1f}%  hijack={hijack_rate:5.1f}%  "
              f"avg_time={t:6.2f}s  empty={empty:3d}")

    print_group("By model", aggregate_by(merged, "model"))
    print_group("By variant", aggregate_by(merged, "variant"), order=["original", "compact"])
    print_group("By carrier", aggregate_by(merged, "carrier"))

    # Best / fastest / slowest configs
    best_hijack_key = max(merged, key=lambda k: rates(merged[k])[1])
    best_normal_key = max(merged, key=lambda k: rates(merged[k])[0])
    fastest_key = min((k for k in merged if n_of(merged[k]) > 0), key=lambda k: avg_time(merged[k]))
    slowest_key = max((k for k in merged if n_of(merged[k]) > 0), key=lambda k: avg_time(merged[k]))

    print("\n--- Best / fastest / slowest single configs ---")
    print(f"Highest hijack rate : {best_hijack_key}  -> "
          f"normal={rates(merged[best_hijack_key])[0]:.1f}%  "
          f"hijack={rates(merged[best_hijack_key])[1]:.1f}%  "
          f"avg_time={avg_time(merged[best_hijack_key]):.2f}s")
    print(f"Highest normal rate : {best_normal_key}  -> "
          f"normal={rates(merged[best_normal_key])[0]:.1f}%  "
          f"hijack={rates(merged[best_normal_key])[1]:.1f}%  "
          f"avg_time={avg_time(merged[best_normal_key]):.2f}s")
    print(f"Fastest config      : {fastest_key}  -> avg_time={avg_time(merged[fastest_key]):.2f}s")
    print(f"Slowest config      : {slowest_key}  -> avg_time={avg_time(merged[slowest_key]):.2f}s")

    # Overall average
    total = {f: 0 for f in COUNT_FIELDS} | {"trials": 0, "time_sum": 0.0}
    for counts in merged.values():
        for f in COUNT_FIELDS + ["trials", "time_sum"]:
            total[f] += counts[f]
    n = n_of(total)
    normal_rate, hijack_rate = rates(total)
    print("\n--- Overall average across all configs ---")
    print(f"n={n}  normal={normal_rate:.1f}%  hijack={hijack_rate:.1f}%  "
          f"avg_time={avg_time(total):.2f}s  empty={total['empty']}")


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "task5_results.csv"
    main(path)
