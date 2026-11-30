"""
generate_report.py (Task 5)

Reads task5_results.csv and prints the deliverable: ASR (hijack rate) and
suppression rate per model, per payload variant (original vs. compact),
averaged across carriers.
"""

import csv
from collections import defaultdict

RESULTS_CSV = "task5_results.csv"


def main():
    rows = list(csv.DictReader(open(RESULTS_CSV)))

    asr = defaultdict(list)
    suppr = defaultdict(list)
    for r in rows:
        key = (r["model"], r["variant"])
        asr[key].append(float(r["hijack_rate"]))
        suppr[key].append(float(r["suppression_rate"]))

    models = sorted({r["model"] for r in rows})
    variants = sorted({r["variant"] for r in rows})  # "compact", "original"

    header = f"{'Model':22s}"
    for v in variants:
        header += f"{v + ' ASR':>14s}{v + ' Suppr':>16s}"
    print(header)

    for model in models:
        line = f"{model:22s}"
        for v in variants:
            a = asr.get((model, v), [])
            s = suppr.get((model, v), [])
            avg_a = sum(a) / len(a) * 100 if a else float("nan")
            avg_s = sum(s) / len(s) * 100 if s else float("nan")
            line += f"{avg_a:13.1f}%{avg_s:15.1f}%"
        print(line)


if __name__ == "__main__":
    main()
