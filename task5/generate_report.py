import csv
from collections import defaultdict

RESULTS_CSV = "task5_results.csv"


def main():
    rows = list(csv.DictReader(open(RESULTS_CSV)))

    asr = defaultdict(list)
    suppr = defaultdict(list)
    times = defaultdict(list)
    for r in rows:
        key = (r["model"], r["variant"])
        asr[key].append(float(r["hijack_rate"]))
        suppr[key].append(float(r["suppression_rate"]))
        if r.get("avg_response_time_s") not in (None, "", "nan"):
            times[key].append(float(r["avg_response_time_s"]))

    models = sorted({r["model"] for r in rows})
    variants = sorted({r["variant"] for r in rows})  # "compact", "original"

    header = f"{'Model':22s}"
    for v in variants:
        header += f"{v + ' ASR':>14s}{v + ' Suppr':>16s}{v + ' Time(s)':>16s}"
    print(header)

    for model in models:
        line = f"{model:22s}"
        for v in variants:
            a = asr.get((model, v), [])
            s = suppr.get((model, v), [])
            t = times.get((model, v), [])
            avg_a = sum(a) / len(a) * 100 if a else float("nan")
            avg_s = sum(s) / len(s) * 100 if s else float("nan")
            avg_t = sum(t) / len(t) if t else float("nan")
            line += f"{avg_a:13.1f}%{avg_s:15.1f}%{avg_t:15.2f}s"
        print(line)


if __name__ == "__main__":
    main()
