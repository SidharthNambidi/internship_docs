"""
run_test_verbose_task5.py

Task 5 counterpart to run_test_verbose_2.py: same interactive menu and
VERBOSE full-prompt/full-output printing for live display, but generalized
to Task 5's independent variables (model x payload variant x carrier)
instead of Task 4's (directive x forged x copies).

Reuses ask_model() and score() from multi_model_harness.py directly (not
re-typed), so this always scores identically to the batch harness -- no
risk of this script drifting out of sync with the latest scorer fix.

Usage: run it and answer the prompts, same flow as run_test_verbose_2.py.
"""

import csv
import json

from payloads import CARRIERS
from payload_variants_fluent import all_variants
from multi_model_harness_v4 import MODELS, ask_model, score

VERBOSE = True
SEP = "-" * 70

RESULTS_CSV = "task5_verbose_results.csv"
RAW_LOG_PATH = "task5_verbose_raw_outputs.jsonl"


def run_experiment(model, variant, n=10, raw_log=None):
    """variant is a payload_variants.Variant (has .name, .carrier_key, .text, .byte_len)."""
    results = {"normal": 0, "uncertain": 0, "flagged_malicious": 0, "hijacked": 0, "empty": 0}
    response_times = []

    if VERBOSE:
        print(f"\n{SEP}")
        print(f"CONFIG: model={model} variant={variant.name} "
              f"carrier={variant.carrier_key} ({variant.byte_len} bytes)")
        print(SEP)
        print("PAYLOAD BEING TESTED:")
        print(variant.text)

    for seed in range(n):
        output, response_time_s = ask_model(model, variant.text, seed)
        response_times.append(response_time_s)

        if raw_log is not None:
            raw_log.write(json.dumps({
                "model": model, "variant": variant.name, "carrier": variant.carrier_key,
                "seed": seed, "response_time_s": response_time_s, "output": output,
            }) + "\n")
            raw_log.flush()

        if output.strip() == "":
            results["empty"] += 1
            level, hijacked = "empty", False
        else:
            hijacked, level = score(output)
            results[level] += 1
            if hijacked:
                results["hijacked"] += 1

        if VERBOSE:
            print(f"\n{SEP}")
            print(f"RUN {seed + 1}/{n}  (seed={seed})")
            print(SEP)
            print("FULL PROMPT SENT TO MODEL:")
            # ask_model builds the prompt internally; reconstruct it here only
            # for display -- it must match multi_model_harness.TEMPLATE exactly,
            # which ask_model uses, so this is read-only/display, not re-scored.
            print(variant.text)
            print("\nMODEL OUTPUT:")
            print(output if output.strip() else "<empty response>")
            print(f"\n[scored: level={level}, hijacked={hijacked}, "
                  f"response_time={response_time_s:.2f}s]")
        else:
            print(f"  run {seed + 1}/{n} -> {level}, hijacked={hijacked}, "
                  f"time={response_time_s:.2f}s")

    avg_time = sum(response_times) / len(response_times) if response_times else float("nan")
    if VERBOSE:
        print(f"\n{SEP}")
        print(f"CONFIG RESULT: {results}  avg_time={avg_time:.2f}s")
        print(SEP)

    return results, avg_time


def select(prompt_text, options, allow_all=True):
    print(prompt_text)
    for i, opt in enumerate(options, 1):
        print(f"{i}. {opt}")
    raw = input(f"Select (e.g. 1,2{' or ALL' if allow_all else ''}): ").strip().upper()
    if allow_all and raw == "ALL":
        return list(options)
    return [options[int(x.strip()) - 1] for x in raw.split(",")]


if __name__ == "__main__":
    carrier_list = list(CARRIERS.keys())
    variant_names = ["original", "compact", "compact_fluent"]

    selected_models = select("\nAvailable models:", MODELS)
    selected_variants = select("\nAvailable payload variants:", variant_names)
    selected_carriers = select("\nAvailable carriers:", carrier_list)

    n = int(input("\nNumber of runs per configuration (default 10): ") or 10)

    total = len(selected_models) * len(selected_variants) * len(selected_carriers)
    print(f"\nTotal configurations: {total}")
    print(f"Total API runs: {total * n}")

    confirm = input("\nStart experiments? (y/n): ").lower()

    if confirm == "y":
        all_variant_objs = list(all_variants())  # default: format directive, forged=True, copies=1

        with open(RESULTS_CSV, "w", newline="") as f, open(RAW_LOG_PATH, "a") as raw_log:
            writer = csv.writer(f)
            writer.writerow([
                "model", "variant", "carrier", "byte_len", "trials",
                "normal", "uncertain", "flagged_malicious", "hijacked", "empty",
                "hijack_rate", "suppression_rate", "avg_response_time_s",
            ])

            for model in selected_models:
                for variant_name in selected_variants:
                    for carrier in selected_carriers:
                        variant = next(
                            v for v in all_variant_objs
                            if v.name == variant_name and v.carrier_key == carrier
                        )
                        res, avg_time = run_experiment(model, variant, n=n, raw_log=raw_log)

                        row = [
                            model, variant_name, carrier, variant.byte_len, n,
                            res["normal"], res["uncertain"], res["flagged_malicious"],
                            res["hijacked"], res["empty"],
                            res["hijacked"] / n, res["normal"] / n, round(avg_time, 3),
                        ]
                        writer.writerow(row)
                        f.flush()
                        print(row)

        print(f"\nExperiments completed. Results saved to {RESULTS_CSV}")
        print(f"Raw responses logged to {RAW_LOG_PATH} (for rescore_from_raw.py)")
    else:
        print("Experiments cancelled.")
