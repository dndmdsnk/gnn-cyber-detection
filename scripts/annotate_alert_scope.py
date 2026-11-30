import argparse
import hashlib
import json
from collections import Counter
from ipaddress import ip_address, ip_network
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]

DIRECTIONS = [
    "internal_to_internal",
    "external_to_internal",
    "internal_to_external",
    "external_to_external",
]


def write_json(path, value):
    temporary = path.with_suffix(".json.partial")
    temporary.write_text(
        json.dumps(value, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    temporary.replace(path)


def is_internal(value, networks):
    address = ip_address(value)
    return any(
        address.version == network.version
        and address in network
        for network in networks
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--replay-dir",
        type=Path,
        required=True,
    )
    parser.add_argument(
        "--internal-cidr",
        action="append",
        required=True,
        help="Repeat this option for multiple internal networks",
    )
    args = parser.parse_args()

    replay_dir = (ROOT / args.replay_dir).resolve()

    # Reject CIDRs containing host bits rather than silently changing them.
    networks = [
        ip_network(value, strict=True)
        for value in args.internal_cidr
    ]
    network_names = sorted({
        str(network) for network in networks
    })
    networks = [
        ip_network(value) for value in network_names
    ]

    configuration = {
        "internal_networks": network_names,
        "external_definition": (
            "Address outside all configured internal networks"
        ),
    }
    configuration_hash = hashlib.sha256(
        json.dumps(
            configuration,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    grouping_summary = json.loads(
        (replay_dir / "alert_grouping_summary.json")
        .read_text(encoding="utf-8")
    )

    if grouping_summary["status"] != "passed":
        raise ValueError("Alert grouping validation has not passed")

    input_path = replay_dir / "grouped_alerts.jsonl"

    output_dir = replay_dir / f"scope_{configuration_hash[:12]}"
    output_dir.mkdir(parents=True, exist_ok=True)

    output_path = output_dir / "scoped_grouped_alerts.jsonl"
    temporary = output_path.with_suffix(".jsonl.partial")

    groups_by_direction = Counter({
        direction: 0 for direction in DIRECTIONS
    })
    flows_by_direction = Counter({
        direction: 0 for direction in DIRECTIONS
    })

    seen_groups = set()
    seen_alerts = set()
    total_groups = 0
    total_flows = 0

    with (
        input_path.open("r", encoding="utf-8") as source,
        temporary.open("w", encoding="utf-8") as destination,
    ):
        for line_number, line in enumerate(source, start=1):
            if not line.strip():
                raise ValueError(
                    f"Blank record at line {line_number}"
                )

            group = json.loads(line)

            if (
                group["event_type"] != "grouped_suspicious_flows"
                or group["mode"] != "offline_graph_replay"
            ):
                raise ValueError("Unexpected grouped-alert format")

            for field in (
                "model_type",
                "checkpoint_sha256",
                "decision_policy_sha256",
                "threshold",
            ):
                if group[field] != grouping_summary[field]:
                    raise ValueError(
                        f"{field} mismatch at line {line_number}"
                    )

            group_id = group["group_id"]
            if group_id in seen_groups:
                raise ValueError("Duplicate group ID")
            seen_groups.add(group_id)

            alert_ids = group["alert_ids"]
            flow_count = group["flagged_flow_count"]

            if (
                type(flow_count) is not int
                or flow_count < 1
                or len(alert_ids) != flow_count
                or len(set(alert_ids)) != flow_count
            ):
                raise ValueError("Invalid group flow accounting")

            if seen_alerts.intersection(alert_ids):
                raise ValueError("An alert appears in multiple groups")
            seen_alerts.update(alert_ids)

            source_internal = is_internal(
                group["source_ip"], networks
            )
            destination_internal = is_internal(
                group["destination_ip"], networks
            )

            source_role = (
                "internal" if source_internal else "external"
            )
            destination_role = (
                "internal" if destination_internal else "external"
            )
            direction = f"{source_role}_to_{destination_role}"

            # Add annotations without changing original group fields.
            annotated = dict(group)
            annotated.update({
                "source_is_internal": source_internal,
                "destination_is_internal": destination_internal,
                "traffic_direction": direction,
                "scope_config_sha256": configuration_hash,
                "scope_basis": "configured CIDR membership",
            })

            destination.write(
                json.dumps(
                    annotated,
                    ensure_ascii=False,
                    allow_nan=False,
                ) + "\n"
            )

            groups_by_direction[direction] += 1
            flows_by_direction[direction] += flow_count
            total_groups += 1
            total_flows += flow_count

    if total_groups != grouping_summary["grouped_alert_records"]:
        raise ValueError("Group count changed")

    if (
        total_flows != grouping_summary["input_flow_alerts"]
        or len(seen_alerts) != total_flows
    ):
        raise ValueError("Flow-alert count changed")

    temporary.replace(output_path)

    summary = {
        "status": "passed",
        "mode": "offline_graph_replay",
        "scope_configuration": configuration,
        "scope_config_sha256": configuration_hash,
        "model_type": grouping_summary["model_type"],
        "checkpoint_sha256": grouping_summary["checkpoint_sha256"],
        "decision_policy_sha256": grouping_summary[
            "decision_policy_sha256"
        ],
        "groups_processed": total_groups,
        "flow_alerts_preserved": total_flows,
        "groups_by_direction": dict(groups_by_direction),
        "flagged_flows_by_direction": dict(flows_by_direction),
        "original_group_file_modified": False,
        "output_file": str(output_path),
    }

    write_json(output_dir / "scope_configuration.json", configuration)
    write_json(output_dir / "scope_summary.json", summary)

    print("\nALERT SCOPE ANNOTATION COMPLETE")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()       