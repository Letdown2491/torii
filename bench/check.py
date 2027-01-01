#!/usr/bin/env python3
"""Fail on a large regression: compare a torii run with bench/baseline.json.

    bench/check.py bench/results/run-.../torii.jsonl

CI machines vary a lot from run to run, so this only catches the kind of
regression the benchmark was added for (a 40 ms floor on every reply, a sync
per event): throughput below a fifth of the baseline, or latency above five
times it plus 10 ms. Both of those regressions were 20 to 40 times off.

A run with no result for a baseline measurement, or with an error recorded
(a relay that never came up, say), fails too: a run that measured nothing
must not pass.
"""
import json
import sys
from pathlib import Path

FACTOR = 5.0
SLACK_MS = 10.0


def load(path):
    out = {}
    for line in Path(path).read_text().splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        out[d["test"] + ("/" + d["query"] if "query" in d else "")] = d
    return out


def main():
    run = load(sys.argv[1])
    base = json.loads((Path(__file__).parent / "baseline.json").read_text())
    failed = [f"{key}: {d['error']}" for key, d in run.items() if "error" in d]
    for key, limits in base.items():
        got = run.get(key)
        if got is None:
            failed.append(f"{key}: no result")
            continue
        for field, want in limits.items():
            have = got.get(field)
            if have is None:
                failed.append(f"{key}: no {field}")
            elif field.endswith("_ms"):
                if have > want * FACTOR + SLACK_MS:
                    failed.append(f"{key} {field}: {have:.1f} ms, baseline {want:.1f} ms")
            elif have < want / FACTOR:
                failed.append(f"{key} {field}: {have:.0f}, baseline {want:.0f}")
            print(f"{key:28} {field:16} {have:>10.1f}   baseline {want:.1f}")
    if failed:
        print("\nRegressions:\n  " + "\n  ".join(failed))
        sys.exit(1)
    print("\nNo large regression.")


if __name__ == "__main__":
    main()
