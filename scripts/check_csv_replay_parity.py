import argparse
import hashlib
import json
import math
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def load_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)

    return digest.hexdigest()


def read_alerts(path, start, end):
    selected = {}

    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue

            alert = json.loads(line)

            if alert["window_start"] != start:
                continue

            if alert["window_end"] != end:
                raise ValueError(
                    f"Window end mismatch: {path}, "
                    f"line {line_number}"
                )

            key = (
                str(alert["source_file"]),
                int(alert["source_record"]),
            )

            if key in selected:
                raise ValueError(
                    f"Repeated flow provenance in {path}: {key}"
                )

            score = float(alert["attack_score"])
            threshold = float(alert["threshold"])

            if (
                not math.isfinite(score)
                or not math.isfinite(threshold)
                or not 0 <= score <= 1
                or not 0 <= threshold <= 1
                or score < threshold
            ):
                raise ValueError(f"Invalid alert score: {key}")

            selected[key] = alert

    return selected


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--csv-dir",
        type=Path,
        required=True,
    )

    parser.add_argument(
        "--replay-dir",
        type=Path,
        default=Path(
            "artifacts/replay/"
            "hybrid_gnn_validation_20261029_111525_256316"
        ),
    )

    args = parser.parse_args()

    csv_dir = (ROOT / args.csv_dir).resolve()
    replay_dir = (ROOT / args.replay_dir).resolve()

    summary = load_json(csv_dir / "summary.json")

    if summary["status"] != "passed":
        raise ValueError("CSV inference did not pass")

    input_path = csv_dir / "input_flows.csv"

    if sha256_file(input_path) != summary["input_csv_sha256"]:
        raise ValueError("Exported input CSV hash mismatch")

    start = summary["window_start"]
    end = summary["window_end"]

    csv_alerts = read_alerts(
        csv_dir / "alerts.jsonl", start, end
    )

    replay_alerts = read_alerts(
        replay_dir / "alerts.jsonl", start, end
    )

    if len(csv_alerts) != summary["flagged_flows"]:
        raise ValueError("CSV alert count differs from summary")

    csv_keys = set(csv_alerts)
    replay_keys = set(replay_alerts)

    only_csv = csv_keys - replay_keys
    only_replay = replay_keys - csv_keys

    if only_csv or only_replay:
        raise ValueError(
            "Flagged flow sets differ. "
            f"CSV only: {len(only_csv)}; "
            f"replay only: {len(only_replay)}"
        )

    exact_fields = [
        "model_type",
        "checkpoint_epoch",
        "checkpoint_sha256",
        "decision_policy_sha256",
        "threshold",
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
    ]

    maximum_score_difference = 0.0

    for key in sorted(csv_keys):
        current = csv_alerts[key]
        previous = replay_alerts[key]

        for field in exact_fields:
            if current[field] != previous[field]:
                raise ValueError(
                    f"{field} differs for flow {key}"
                )

        for field in [
            "model_type",
            "checkpoint_epoch",
            "checkpoint_sha256",
            "decision_policy_sha256",
            "threshold",
        ]:
            if current[field] != summary[field]:
                raise ValueError(
                    f"Alert disagrees with summary: {field}"
                )

        difference = abs(
            float(current["attack_score"])
            - float(previous["attack_score"])
        )

        maximum_score_difference = max(
            maximum_score_difference,
            difference,
        )

    # Small CPU/GPU numerical differences are allowed.
    if maximum_score_difference > 1e-5:
        raise ValueError(
            "Alert score difference exceeds tolerance: "
            f"{maximum_score_difference}"
        )

    report = {
        "status": "passed",
        "window_start": start,
        "window_end": end,
        "csv_flagged_flows": len(csv_alerts),
        "replay_flagged_flows": len(replay_alerts),
        "same_flagged_flow_records": True,
        "endpoint_and_policy_fields_match": True,
        "maximum_alert_score_difference": (
            maximum_score_difference
        ),
        "score_absolute_tolerance": 1e-5,
        "comparison_scope": (
            "Flagged flows in one window; "
            "unflagged scores are not compared"
        ),
        "ground_truth_used": False,
        "original_files_modified": False,
    }

    destination = csv_dir / "replay_parity_report.json"

    destination.write_text(
        json.dumps(report, indent=2, allow_nan=False),
        encoding="utf-8",
    )

    print("CSV / GRAPH REPLAY ALERT PARITY CHECK PASSED")
    print(json.dumps(report, indent=2))
    print(f"\nReport saved: {destination}")


if __name__ == "__main__":
    main()