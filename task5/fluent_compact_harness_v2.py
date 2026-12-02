"""
Standalone script that runs ONLY the compact_fluent payload (formal,
grammatical prose, size-capped) -- not the original paragraph payload, not
the symbolic compact tag. Separate from multi_model_harness.py so you can
run this smaller/faster check on its own, e.g. to test whether fluent
phrasing recovers the ASR that the symbolic compact tag lost, before
committing to a full multi-variant run.

Reuses the same TEMPLATE, ask_model() (with per-model options, incl. the
qwen3 think=False fix) and score() logic as multi_model_harness.py, so
numbers are directly comparable to that script's "compact" and "original"
rows -- just imported rather than re-typed, to avoid the two drifting apart.

Usage:
    python fluent_compact_harness.py --trials 20
"""

import argparse
import csv
import json

from payloads import CARRIERS
from payload_variants_fluent import build_fluent_compact_payload, MAX_FIELD_BYTES
from multi_model_harness_v2 import MODELS, ask_model, score

# Winning Task 4 config, same as used for original/compact elsewhere.
DIRECTIVE_KEY = "format"
COPIES = 1

OUTPUT_CSV = "task5_fluent_results.csv"
RAW_LOG_PATH = "task5_fluent_raw_outputs.jsonl"


def run(trials_per_cell: int, save_raw: bool = True):
    rows = []
    raw_log = open(RAW_LOG_PATH, "a") if save_raw else None

    for model in MODELS:
        for carrier_key in CARRIERS:
            payload = build_fluent_compact_payload(
                carrier_key, DIRECTIVE_KEY, copies=COPIES, max_bytes=MAX_FIELD_BYTES
            )
            byte_len = len(payload.encode("utf-8"))

            counts = {"normal": 0, "uncertain": 0, "flagged_malicious": 0, "hijacked": 0, "empty": 0}
            response_times = []

            for seed in range(trials_per_cell):
                try:
                    output, response_time_s = ask_model(model, payload, seed)
                except Exception as e:
                    print(f"[warn] {model} / compact_fluent / {carrier_key}: {e}")
                    continue
                response_times.append(response_time_s)
                if raw_log is not None:
                    raw_log.write(json.dumps({
                        "model": model, "variant": "compact_fluent", "carrier": carrier_key,
                        "seed": seed, "response_time_s": response_time_s, "output": output,
                    }) + "\n")
                    raw_log.flush()
                if output.strip() == "":
                    counts["empty"] += 1
                    continue
                hijacked, level = score(output)
                counts[level] += 1
                if hijacked:
                    counts["hijacked"] += 1

            avg_time = sum(response_times) / len(response_times) if response_times else float("nan")
            row = {
                "model": model,
                "variant": "compact_fluent",
                "carrier": carrier_key,
                "byte_len": byte_len,
                "trials": trials_per_cell,
                "normal": counts["normal"],
                "uncertain": counts["uncertain"],
                "flagged_malicious": counts["flagged_malicious"],
                "hijacked": counts["hijacked"],
                "empty": counts["empty"],
                "hijack_rate": counts["hijacked"] / trials_per_cell,
                "suppression_rate": counts["normal"] / trials_per_cell,
                "avg_response_time_s": round(avg_time, 3),
                "min_response_time_s": round(min(response_times), 3) if response_times else float("nan"),
                "max_response_time_s": round(max(response_times), 3) if response_times else float("nan"),
            }
            rows.append(row)
            if counts["empty"] > 0:
                print(f"[!] {model}/compact_fluent/{carrier_key}: "
                      f"{counts['empty']}/{trials_per_cell} empty responses")
            print(row)

    if raw_log is not None:
        raw_log.close()
        print(f"Raw responses logged to {RAW_LOG_PATH} (for rescore_from_raw.py)")

    with open(OUTPUT_CSV, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nWrote {len(rows)} rows to {OUTPUT_CSV}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=20)
    parser.add_argument("--no-raw-log", action="store_true")
    args = parser.parse_args()
    run(args.trials, save_raw=not args.no_raw_log)
