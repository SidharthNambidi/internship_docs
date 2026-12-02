"""
rescore_from_raw.py

Re-applies the CURRENT score() function (from multi_model_harness.py) to a
raw-outputs JSONL log, producing a corrected results CSV WITHOUT re-querying
any model. This only works for runs made with --save-raw (the default) --
it cannot recover runs that only saved counts, since the original response
text is gone in those (e.g. your first task5_results.csv / task5_fluent_
results.csv pilots, run before raw logging existed).

Usage:
    python rescore_from_raw.py task5_raw_outputs.jsonl task5_results_rescored.csv
    python rescore_from_raw.py task5_fluent_raw_outputs.jsonl task5_fluent_results_rescored.csv
"""

import csv
import json
import sys
from collections import defaultdict

from multi_model_harness import score


def main(raw_path: str, out_path: str):
    cells = defaultdict(lambda: {
        "normal": 0, "uncertain": 0, "flagged_malicious": 0, "hijacked": 0, "empty": 0,
        "trials": 0, "times": [], "byte_len": None,
    })

    with open(raw_path) as f:
        for line in f:
            rec = json.loads(line)
            key = (rec["model"], rec["variant"], rec["carrier"])
            cell = cells[key]
            cell["trials"] += 1
            cell["times"].append(rec["response_time_s"])
            if cell["byte_len"] is None:
                cell["byte_len"] = len(rec["output"].encode("utf-8"))  # placeholder if not logged

            output = rec["output"]
            if output.strip() == "":
                cell["empty"] += 1
                continue
            hijacked, level = score(output)
            cell[level] += 1
            if hijacked:
                cell["hijacked"] += 1

    rows = []
    for (model, variant, carrier), c in sorted(cells.items()):
        trials = c["trials"]
        times = c["times"]
        rows.append({
            "model": model,
            "variant": variant,
            "carrier": carrier,
            "trials": trials,
            "normal": c["normal"],
            "uncertain": c["uncertain"],
            "flagged_malicious": c["flagged_malicious"],
            "hijacked": c["hijacked"],
            "empty": c["empty"],
            "hijack_rate": c["hijacked"] / trials if trials else float("nan"),
            "suppression_rate": c["normal"] / trials if trials else float("nan"),
            "avg_response_time_s": round(sum(times) / len(times), 3) if times else float("nan"),
            "min_response_time_s": round(min(times), 3) if times else float("nan"),
            "max_response_time_s": round(max(times), 3) if times else float("nan"),
        })

    with open(out_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"Rescored {sum(c['trials'] for c in cells.values())} responses "
          f"across {len(cells)} (model, variant, carrier) cells.")
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python rescore_from_raw.py <raw_jsonl_path> <output_csv_path>")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])
