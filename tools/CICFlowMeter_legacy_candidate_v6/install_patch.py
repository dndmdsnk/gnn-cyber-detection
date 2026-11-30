"""Clone the user's existing buildable project and patch only the new copy."""
import argparse
import hashlib
import json
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent


def normalized_hash(path):
    return hashlib.sha256(path.read_text(encoding="utf-8-sig").encode("utf-8")).hexdigest()


def install(source, destination):
    source, destination = Path(source).resolve(), Path(destination).resolve()
    if not source.is_dir():
        raise FileNotFoundError(source)
    if destination.exists() or destination.is_relative_to(source):
        raise ValueError("Destination must be new and outside the original source project.")
    manifest = json.loads((HERE / "manifest.json").read_text(encoding="utf-8"))
    for name, rule in manifest["files"].items():
        if normalized_hash(source / name) != rule["source_normalized_sha256"]:
            raise ValueError(f"Source differs from reviewed version: {name}. No copy was changed.")
        if normalized_hash(HERE / rule["patch_file"]) != rule["patched_normalized_sha256"]:
            raise ValueError(f"Patch integrity failure: {name}")
    shutil.copytree(source, destination, ignore=shutil.ignore_patterns(
        ".git", ".gradle", "build", "logs", "out", "__pycache__"))
    for name, rule in manifest["files"].items():
        shutil.copyfile(HERE / rule["patch_file"], destination / name)
    (destination / "legacy_candidate_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Separate candidate source: {destination}", flush=True)
    return destination


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args()
    install(args.source, args.destination)
