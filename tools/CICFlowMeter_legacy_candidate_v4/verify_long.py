"""Comparison helpers for the selected V4 long-fixture records."""
import argparse
import csv
import hashlib
import json
import math
import os
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Packet-derived candidate segments; alignment is investigated, not assumed globally.
SEGMENTS = {
    "tcp_60537": (1499095150316511, 1499095270316498),
    "tcp_39778": (1499104017830149, 1499104137830124),
    "udp_55421": (1499111214081570, 1499111334081535),
}
ALIASES = {
    "Source IP": "Src IP", "Destination IP": "Dst IP",
    "Source Port": "Src Port", "Destination Port": "Dst Port",
    "Total Fwd Packets": "Total Fwd Packet", "Total Backward Packets": "Total Bwd packets",
    "Total Length of Fwd Packets": "Total Length of Fwd Packet",
    "Total Length of Bwd Packets": "Total Length of Bwd Packet",
    "Min Packet Length": "Packet Length Min", "Max Packet Length": "Packet Length Max",
    "Avg Fwd Segment Size": "Fwd Segment Size Avg", "Avg Bwd Segment Size": "Bwd Segment Size Avg",
    "CWE Flag Count": "CWR Flag Count", "Fwd Avg Bytes/Bulk": "Fwd Bytes/Bulk Avg",
    "Bwd Avg Bytes/Bulk": "Bwd Bytes/Bulk Avg", "Fwd Avg Packets/Bulk": "Fwd Packet/Bulk Avg",
    "Bwd Avg Packets/Bulk": "Bwd Packet/Bulk Avg", "Fwd Avg Bulk Rate": "Fwd Bulk Rate Avg",
    "Bwd Avg Bulk Rate": "Bwd Bulk Rate Avg", "Init_Win_bytes_forward": "FWD Init Win Bytes",
    "Init_Win_bytes_backward": "Bwd Init Win Bytes", "act_data_pkt_fwd": "Fwd Act Data Pkts",
    "min_seg_size_forward": "Fwd Seg Size Min",
}


def sha(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def compare(path, reference):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or len(reader.fieldnames) != 95 or len(set(reader.fieldnames)) != 95:
            raise ValueError(f"Expected 95 unique candidate columns: {path}")
        rows = list(reader)
    if any(None in row or None in row.values() for row in rows):
        raise ValueError(f"Malformed candidate rows: {path}")
    if any(row["Export Metadata Version"] != "legacy_candidate_v4" for row in rows):
        raise ValueError("CSV has a different exporter profile")
    name = reference["fixture"]
    start, end = SEGMENTS[name]
    result = {"fixture": name, "original_record": reference["parsed_source_record"],
              "candidate_rows": len(rows), "candidate_csv_sha256": sha(path),
              "expected_packet_segment_start_us": start, "expected_packet_segment_end_us": end}
    hits = [row for row in rows if int(row["Export Flow Start Unix Us"]) == start
            and int(row["Export Flow Last Seen Unix Us"]) == end]
    if len(hits) != 1:
        return {**result, "status": "segment_not_uniquely_matched", "matching_segments": len(hits),
                "available_segments": [{k: row[k] for k in ("Export Flow Start Unix Us",
                 "Export Flow Last Seen Unix Us", "Flow Duration", "Total Fwd Packet", "Total Bwd packets")}
                 for row in rows]}
    row = hits[0]
    original = {f["column_name"]: f["original_value"] for f in reference["fields"]}
    identity = ("Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol")
    if any(row[ALIASES.get(k, k)] != original[k] for k in identity):
        return {**result, "status": "segment_endpoint_mismatch"}
    checks = []
    for field in reference["fields"]:
        name = field["column_name"]
        if name in {"Flow ID", "Timestamp", "Label", "Source IP", "Destination IP"}:
            continue
        a, b = float(field["original_value"]), float(row[ALIASES.get(name, name)])
        equal = math.isfinite(a) and math.isfinite(b) and math.isclose(a, b, rel_tol=1e-8, abs_tol=1e-8)
        checks.append({"field": name, "original_column_position": field["column_position"],
                       "original_string": field["original_value"],
                       "candidate_string": row[ALIASES.get(name, name)], "matches": equal})
    mismatches = [c for c in checks if not c["matches"]]
    return {**result, "status": "compared_with_mismatches" if mismatches else "selected_record_values_match",
            "numeric_column_checks": len(checks), "mismatch_count": len(mismatches),
            "checks": checks, "mismatches": mismatches,
            "alignment_basis": "Exact packet-derived candidate start/end and oriented endpoints; original duration and packet counts are included in comparisons. No global timezone mapping asserted."}

