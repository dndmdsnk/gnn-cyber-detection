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
from verify_long import ALIASES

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

