"""Compare frozen numeric inputs for the five development reference flows.

Uses the already fitted parameters; no graph construction or model inference.
Matches the recorded cleaning, log1p, mean imputation, scale and float32 output.
"""
import csv
import hashlib
import json
import math
import struct
from pathlib import Path
from verify_long import ALIASES, SEGMENTS

EXPECTED_PREPROCESSOR_SHA256 = "9aa9347334324d48bed0cdd22249dea2c9f876c7798aec2de7d98b11c525b4d6"


def transform(values, config, candidate=False):
    result, names = [], []
    for name in config["input_features"]:
        raw = values[ALIASES.get(name, name) if candidate else name]
        try:
            value = float(raw)
        except (ValueError, TypeError):
            value = float("nan")
        missing = not math.isfinite(value) or value < 0
        settings = config["parameters"][name]
        if settings["keep_value"]:
            center, scale = settings["log1p_imputation_mean"], settings["scale_after_mean_imputation"]
            if center is None or not math.isfinite(center) or not math.isfinite(scale) or scale <= 0:
                raise ValueError(f"Invalid frozen parameters for {name}")
            transformed = 0.0 if missing else (math.log1p(value) - center) / scale
            result.append(struct.unpack("f", struct.pack("f", transformed))[0]); names.append(name)
        if settings["keep_missing_indicator"]:
            result.append(float(missing)); names.append(name + "__missing")
    if names != config["output_features"] or len(result) != 75 or not all(map(math.isfinite, result)):
        raise ValueError("Unexpected frozen feature order, count or nonfinite output")
    return result


def audit(project_root, work, fixtures):
    parameter_path = project_root / "artifacts/preprocessing/numeric_preprocessor.json"
    raw = parameter_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != EXPECTED_PREPROCESSOR_SHA256:
        raise ValueError("Frozen preprocessor hash differs. Export reports remain available; do not refit.")
    config = json.loads(raw)
    short = json.loads((fixtures / "original_1031_reference.json").read_text(encoding="utf-8"))["records"]
    long = json.loads((fixtures / "original_long_references.json").read_text(encoding="utf-8"))["records"]
    tasks = [(r, work / "flows/endpoint_1031.pcap_Flow.csv",
              1499082998033562 if r["parsed_source_record"] == 9 else 1499082998034219) for r in short]
    tasks += [(r, work / "long_flows" / r["fixture"] / (r["fixture"] + ".pcap_Flow.csv"),
               SEGMENTS[r["fixture"]][0]) for r in long if r["fixture"] != "udp_55421"]
    results = []
    for reference, path, start in tasks:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames or len(reader.fieldnames) != 95 or len(set(reader.fieldnames)) != 95:
                raise ValueError("Invalid candidate CSV schema")
            hits = [row for row in reader if int(row["Export Flow Start Unix Us"]) == start]
        if len(hits) != 1 or hits[0]["Export Metadata Version"] != "legacy_candidate_v5":
            raise ValueError("Candidate record/profile did not match")
        original = {f["column_name"]: f["original_value"] for f in reference["fields"]}
        a, b = transform(original, config), transform(hits[0], config, True)
        differences = [{"feature": name, "original_transformed": x, "candidate_transformed": y,
                        "absolute_difference": abs(x-y)} for name, x, y in zip(config["output_features"], a, b)
                       if not math.isclose(x, y, rel_tol=1e-6, abs_tol=1e-6)]
        result = {"original_record": reference["parsed_source_record"],
                  "fixture": reference.get("fixture", "endpoint_1031"),
                  "feature_count": len(a), "exactly_equal_float32_features": sum(x == y for x, y in zip(a, b)),
                  "differences_beyond_tolerance": differences,
                  "maximum_absolute_difference": max(abs(x-y) for x, y in zip(a, b))}
        results.append(result)
        print(f"Model features, record {result['original_record']}: {len(differences)} differences beyond tolerance")
    report = {"status": "comparison_complete", "preprocessor_sha256": digest,
              "records": results, "rtol": 1e-6, "atol": 1e-6,
              "preprocessing_refitted": False, "model_inference_performed": False,
              "scope": "Four TCP development flows only; edge features only, no node aggregation or graph completeness validation."}
    (work / "model_feature_comparison.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report
