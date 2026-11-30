import json
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import torch

from build_first_graph import build_graph, REQUIRED_KEYS


ROOT = Path(__file__).resolve().parents[1]
SHARD_DIR = ROOT / "data/processed/cicids2017/feature_shards"
OUTPUT_DIR = ROOT / "data/graphs/cicids2017"
INPUT_MANIFEST = SHARD_DIR / "manifest.json"

EXPECTED_ROWS = {
    "train": 1_668_477,
    "validation": 458_953,
    "test": 703_198,
}
EXPECTED_GRAPHS = {
    "train": 299,
    "validation": 98,
    "test": 97,
}
EXPECTED_ATTACKS = {
    "train": 266_507,
    "validation": 2_216,
    "test": 288_923,
}

FLOW_KEYS = [
    key for key in REQUIRED_KEYS
    if key not in {"split", "window_start"}
]


def stage_windows(manifest, staging_dir):
    segments = defaultdict(list)
    window_splits = {}
    staged_rows = Counter()

    for index, item in enumerate(manifest["shards"]):
        path = SHARD_DIR / item["file"]
        split = item["split"]

        if split not in EXPECTED_ROWS:
            raise ValueError(f"Unexpected split: {split}")

        print(
            f"Grouping shard {index + 1}/{len(manifest['shards'])}",
            flush=True,
        )

        with np.load(path, allow_pickle=False) as shard:
            absent = set(REQUIRED_KEYS) - set(shard.files)
            if absent:
                raise ValueError(f"{path.name}: missing {sorted(absent)}")

            if str(shard["split"].item()) != split:
                raise ValueError(f"Split mismatch: {path.name}")

            arrays = {
                key: shard[key]
                for key in FLOW_KEYS + ["window_start"]
            }

        expected_rows = int(item["rows"])
        for key, array in arrays.items():
            if array.shape[0] != expected_rows:
                raise ValueError(f"Row mismatch: {path.name}, {key}")

        windows = arrays["window_start"].astype(str)

        for segment_number, window in enumerate(np.unique(windows)):
            window = str(window)

            if window in window_splits and window_splits[window] != split:
                raise ValueError(f"Window spans multiple splits: {window}")
            window_splits[window] = split

            mask = windows == window
            segment_path = (
                staging_dir / f"{index:04d}_{segment_number:04d}.npz"
            )

            # Uncompressed temporary segments reduce compression work.
            np.savez(
                segment_path,
                **{key: arrays[key][mask] for key in FLOW_KEYS},
            )
            segments[(split, window)].append(segment_path)
            staged_rows[split] += int(mask.sum())

    if dict(staged_rows) != EXPECTED_ROWS:
        raise ValueError(f"Staged counts differ: {dict(staged_rows)}")

    return segments


def read_segments(paths):
    pieces = {key: [] for key in FLOW_KEYS}

    for path in paths:
        with np.load(path, allow_pickle=False) as segment:
            for key in FLOW_KEYS:
                pieces[key].append(segment[key])

    return {
        key: np.concatenate(values, axis=0)
        for key, values in pieces.items()
    }


def make_metadata(flows, node_ips, split, window, manifest):
    ends = sorted(set(flows["window_end"].astype(str).tolist()))
    if len(ends) != 1:
        raise ValueError(f"Inconsistent window end: {window}")

    feature_names = manifest["feature_names"]

    return {
        "split": split,
        "window_start": window,
        "window_end": ends[0],
        "node_ips": node_ips.tolist(),
        "edge_feature_names": feature_names,
        "node_feature_order": (
            ["log1p_outgoing_count", "log1p_incoming_count"]
            + [f"outgoing_mean::{name}" for name in feature_names]
            + [f"incoming_mean::{name}" for name in feature_names]
        ),
        "source_file": flows["source_file"].astype(str).tolist(),
        "source_record": flows["source_record"].astype(
            np.int64
        ).tolist(),
        "original_labels": flows["label"].astype(str).tolist(),
        "source_port": flows["source_port"].astype(np.int64).tolist(),
        "destination_port": flows["destination_port"].astype(
            np.int64
        ).tolist(),
        "protocol": flows["protocol"].astype(np.int64).tolist(),
        "preprocessor_sha256": manifest["preprocessor_sha256"],
    }


def main():
    manifest = json.loads(
        INPUT_MANIFEST.read_text(encoding="utf-8")
    )

    if (
        manifest["feature_count"] != 75
        or len(manifest["feature_names"]) != 75
    ):
        raise ValueError("Expected 75 edge features")

    names = [item["file"] for item in manifest["shards"]]
    if len(set(names)) != len(names):
        raise ValueError("Repeated shard in input manifest")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    for split in EXPECTED_ROWS:
        (OUTPUT_DIR / split).mkdir(exist_ok=True)

    graph_counts = Counter()
    edge_counts = Counter()
    attack_counts = Counter()
    entries = []

    with tempfile.TemporaryDirectory(
        prefix="window_staging_", dir=OUTPUT_DIR
    ) as temporary_directory:
        segments = stage_windows(
            manifest, Path(temporary_directory)
        )

        observed_graphs = Counter(
            split for split, window in segments
        )
        if dict(observed_graphs) != EXPECTED_GRAPHS:
            raise ValueError(
                f"Window counts differ: {dict(observed_graphs)}"
            )

        ordered_windows = sorted(
            segments, key=lambda item: item[1]
        )

        for index, (split, window) in enumerate(ordered_windows, start=1):
            print(
                f"Building graph {index}/{len(ordered_windows)}: "
                f"{split} {window}",
                flush=True,
            )

            flows = read_segments(segments[(split, window)])
            graph, node_ips = build_graph(flows)
            metadata = make_metadata(
                flows, node_ips, split, window, manifest
            )

            stamp = (
                window.replace("-", "")
                .replace(":", "")
                .replace(" ", "T")
            )
            relative_path = Path(split) / f"{stamp}.pt"
            destination = OUTPUT_DIR / relative_path
            temporary = destination.with_suffix(".pt.partial")

            torch.save(
                {"graph": graph.to_dict(), "metadata": metadata},
                temporary,
            )
            temporary.replace(destination)

            edges = int(graph.num_edges)
            attacks = int(graph.edge_y.sum().item())

            graph_counts[split] += 1
            edge_counts[split] += edges
            attack_counts[split] += attacks

            entries.append({
                "file": relative_path.as_posix(),
                "split": split,
                "window_start": window,
                "window_end": metadata["window_end"],
                "nodes": int(graph.num_nodes),
                "edges": edges,
                "benign_edges": edges - attacks,
                "attack_edges": attacks,
                "original_label_counts": dict(
                    Counter(metadata["original_labels"])
                ),
            })

            # Each segment has now been consumed.
            for segment_path in segments[(split, window)]:
                segment_path.unlink()

    if dict(graph_counts) != EXPECTED_GRAPHS:
        raise ValueError("Final graph counts differ")
    if dict(edge_counts) != EXPECTED_ROWS:
        raise ValueError("Final edge counts differ")
    if dict(attack_counts) != EXPECTED_ATTACKS:
        raise ValueError("Final attack counts differ")

    report = {
        "graph_count": len(entries),
        "graphs_by_split": dict(graph_counts),
        "edges_by_split": dict(edge_counts),
        "attack_edges_by_split": dict(attack_counts),
        "node_feature_count": 152,
        "edge_feature_count": 75,
        "preprocessor_sha256": manifest["preprocessor_sha256"],
        "graphs": entries,
    }

    output_manifest = OUTPUT_DIR / "graph_manifest.json"
    temporary_manifest = output_manifest.with_suffix(".json.partial")
    temporary_manifest.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )
    temporary_manifest.replace(output_manifest)

    print("\nGRAPH BUILD COMPLETE")
    print(f"Graphs: {len(entries)}")
    print(f"Graphs by split: {dict(graph_counts)}")
    print(f"Edges by split: {dict(edge_counts)}")
    print(f"Attack edges by split: {dict(attack_counts)}")
    print(f"Manifest saved: {output_manifest}")


if __name__ == "__main__":
    main()