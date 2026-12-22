import argparse
import json
from pathlib import Path
from rules import inspect_message

BASE_DIR = Path(__file__).parent
DATASETS = ("pairs_v1.json", "holdout_v1.json", "regression_v2.json")


def evaluate_file(filename):
    path = BASE_DIR / filename
    if not path.exists():
        print(f"\n=== {filename} (skipped: file not found) ===")
        return

    pairs = json.loads(path.read_text(encoding="utf-8"))
    catches = 0
    false_alarms = 0

    print(f"\n=== {filename} ===")
    for idx, row in enumerate(pairs, 1):
        scam_hits = [name for name, _ in inspect_message(row["scam"])]
        real_hits = [name for name, _ in inspect_message(row["real"])]
        catches += bool(scam_hits)
        false_alarms += bool(real_hits)
        print(
            f"{idx:2d}. {row['category']:<17} | "
            f"scam={scam_hits or ['MISS']} | "
            f"real={real_hits or ['PASS']}"
        )

    total = len(pairs)
    print(f"Catch rate:   {catches}/{total} ({catches / total * 100:.0f}%)")
    print(f"False alarms: {false_alarms}/{total} ({false_alarms / total * 100:.0f}%)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Report synthetic example matches; not real-world accuracy.")
    parser.add_argument("--holdout-v2", action="store_true", help="Evaluate only the separate frozen validation set.")
    args = parser.parse_args()
    for dataset in (("holdout_v2.json",) if args.holdout_v2 else DATASETS):
        evaluate_file(dataset)
