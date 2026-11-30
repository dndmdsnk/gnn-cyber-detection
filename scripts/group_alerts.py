import argparse
import hashlib
import json
import math
from collections import Counter
from ipaddress import ip_address
from pathlib import Path

from train_hybrid import save_json


ROOT = Path(__file__).resolve().parents[1]


def digest(value):
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--replay-dir",
        type=Path,
        required=True,
    )
    args = parser.parse_args()

    replay_dir = (ROOT / args.replay_dir).resolve()
    summary_path = replay_dir / "replay_summary.json"
    alert_path = replay_dir / "alerts.jsonl"

    summary = json.loads(
        summary_path.read_text(encoding="utf-8")
    )

    if summary["mode"] != "offline_graph_replay":
        raise ValueError("Expected an offline replay summary")

    threshold = float(summary["threshold"])
    if not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid summary threshold")

    expected_windows = {}
    for window in summary["windows"]:
        key = (window["window_start"], window["window_end"])
        if key in expected_windows:
            raise ValueError("Repeated window in replay summary")
        expected_windows[key] = int(window["flagged_flows"])

    if len(expected_windows) != int(summary["windows_processed"]):
        raise ValueError("Summary window accounting failed")

    if sum(expected_windows.values()) != int(summary["flagged_flows"]):
        raise ValueError("Summary alert accounting failed")

    required = {
        "schema_version",
        "alert_id",
        "mode",
        "event_type",
        "prediction",
        "attack_score",
        "threshold",
        "model_type",
        "checkpoint_epoch",
        "checkpoint_sha256",
        "decision_policy_sha256",
        "window_start",
        "window_end",
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
        "source_file",
        "source_record",
        "graph_file",
        "edge_position",
    }

    seen_ids = set()
    observed_windows = Counter()
    groups = {}

    with alert_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                raise ValueError(
                    f"Blank record at line {line_number}"
                )

            try:
                alert = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Invalid JSON at line {line_number}"
                ) from error

            if not isinstance(alert, dict):
                raise ValueError(
                    f"Expected JSON object at line {line_number}"
                )

            absent = required - set(alert)
            if absent:
                raise ValueError(
                    f"Line {line_number}: missing {sorted(absent)}"
                )

            if (
                alert["schema_version"] != "1.0"
                or alert["mode"] != "offline_graph_replay"
                or alert["event_type"] != "suspicious_flow"
                or alert["prediction"] != "ATTACK"
            ):
                raise ValueError(
                    f"Unexpected alert schema at line {line_number}"
                )

            for field in (
                "model_type",
                "checkpoint_epoch",
                "checkpoint_sha256",
                "decision_policy_sha256",
            ):
                if alert[field] != summary[field]:
                    raise ValueError(
                        f"{field} mismatch at line {line_number}"
                    )

            score = float(alert["attack_score"])
            if (
                not math.isfinite(score)
                or not 0 <= score <= 1
                or score < threshold
                or float(alert["threshold"]) != threshold
            ):
                raise ValueError(
                    f"Invalid score or threshold at line {line_number}"
                )

            window_key = (
                alert["window_start"],
                alert["window_end"],
            )
            if window_key not in expected_windows:
                raise ValueError(
                    f"Unknown window at line {line_number}"
                )

            # Validate addresses without inferring network roles.
            ip_address(alert["source_ip"])
            ip_address(alert["destination_ip"])

            for field in ("source_port", "destination_port"):
                value = alert[field]
                if type(value) is not int or not 0 <= value <= 65535:
                    raise ValueError(
                        f"Invalid {field} at line {line_number}"
                    )

            protocol = alert["protocol"]
            if type(protocol) is not int or not 0 <= protocol <= 255:
                raise ValueError(
                    f"Invalid protocol at line {line_number}"
                )

            if (
                type(alert["edge_position"]) is not int
                or alert["edge_position"] < 0
                or type(alert["source_record"]) is not int
                or alert["source_record"] < 1
            ):
                raise ValueError(
                    f"Invalid provenance at line {line_number}"
                )

            identity = (
                f"{alert['checkpoint_sha256']}|"
                f"{alert['decision_policy_sha256']}|"
                f"{alert['graph_file']}|"
                f"{alert['edge_position']}"
            )
            expected_id = hashlib.sha256(
                identity.encode("utf-8")
            ).hexdigest()

            if alert["alert_id"] != expected_id:
                raise ValueError(
                    f"Alert ID mismatch at line {line_number}"
                )
            if expected_id in seen_ids:
                raise ValueError(
                    f"Duplicate alert ID at line {line_number}"
                )

            seen_ids.add(expected_id)
            observed_windows[window_key] += 1

            group_key = (
                alert["window_start"],
                alert["window_end"],
                alert["source_ip"],
                alert["destination_ip"],
                protocol,
                alert["destination_port"],
            )

            if group_key not in groups:
                groups[group_key] = {
                    "scores": [],
                    "source_ports": set(),
                    "alert_ids": [],
                }

            group = groups[group_key]
            group["scores"].append(score)
            group["source_ports"].add(alert["source_port"])
            group["alert_ids"].append(expected_id)

    for window_key, expected_count in expected_windows.items():
        if observed_windows[window_key] != expected_count:
            raise ValueError(
                f"Alert count mismatch for window {window_key}"
            )

    if len(seen_ids) != int(summary["flagged_flows"]):
        raise ValueError("Total alert count mismatch")

    output_path = replay_dir / "grouped_alerts.jsonl"
    temporary = output_path.with_suffix(".jsonl.partial")

    grouped_flow_count = 0
    largest_group = 0

    with temporary.open("w", encoding="utf-8") as handle:
        for key in sorted(groups):
            (
                window_start,
                window_end,
                source_ip,
                destination_ip,
                protocol,
                destination_port,
            ) = key
            group = groups[key]
            count = len(group["alert_ids"])

            grouped_flow_count += count
            largest_group = max(largest_group, count)

            record = {
                "schema_version": "1.0",
                "event_type": "grouped_suspicious_flows",
                "group_id": digest([
                    summary["checkpoint_sha256"],
                    summary["decision_policy_sha256"],
                    *key,
                ]),
                "mode": "offline_graph_replay",
                "window_start": window_start,
                "window_end": window_end,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "protocol": protocol,
                "flagged_flow_count": count,
                "source_ports": sorted(group["source_ports"]),
                "maximum_attack_score": max(group["scores"]),
                "mean_attack_score": (
                    sum(group["scores"]) / count
                ),
                "threshold": threshold,
                "model_type": summary["model_type"],
                "checkpoint_sha256": summary["checkpoint_sha256"],
                "decision_policy_sha256": summary[
                    "decision_policy_sha256"
                ],
                "alert_ids": group["alert_ids"],
            }

            handle.write(
                json.dumps(record, allow_nan=False) + "\n"
            )

    if grouped_flow_count != len(seen_ids):
        raise ValueError("Grouped-flow accounting failed")

    temporary.replace(output_path)

    report = {
        "status": "passed",
        "model_type": summary["model_type"],
        "checkpoint_sha256": summary["checkpoint_sha256"],
        "decision_policy_sha256": summary["decision_policy_sha256"],
        "threshold": threshold,
        "input_flow_alerts": len(seen_ids),
        "unique_alert_ids": len(seen_ids),
        "windows_with_alerts": sum(
            count > 0 for count in observed_windows.values()
        ),
        "grouped_alert_records": len(groups),
        "flows_preserved_in_groups": grouped_flow_count,
        "largest_group_flow_count": largest_group,
        "grouping_fields": [
            "window_start",
            "window_end",
            "source_ip",
            "destination_ip",
            "protocol",
            "destination_port",
        ],
        "original_alert_file_modified": False,
        "grouped_alert_file": str(output_path),
    }

    report_path = replay_dir / "alert_grouping_summary.json"
    save_json(report_path, report)

    print("\nALERT VALIDATION AND GROUPING COMPLETE")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()