"""Create a separate, source-hash-checked CICFlowMeter instrumentation copy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


BUNDLE = Path(__file__).resolve().parent
PACKAGE = Path("src/main/java/cic/cs/unb/ca/jnetpcap")


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(path, expected):
    if not path.is_file() or fingerprint(path) != expected:
        raise ValueError(f"Missing file or SHA-256 mismatch: {path}")


def run_snapshot_checks():
    suffix = ".exe" if os.name == "nt" else ""
    java_home = os.environ.get("JAVA_HOME")
    javac = Path(java_home) / "bin" / ("javac" + suffix) if java_home else None
    if javac is None or not javac.is_file():
        found = shutil.which("javac")
        javac = Path(found) if found else None
    if javac is None:
        raise RuntimeError("JDK compiler not found. Check JAVA_HOME and javac -version.")
    java = javac.parent / ("java" + suffix)
    if not java.is_file():
        raise RuntimeError(f"Java runtime not found beside compiler: {java}")
    with tempfile.TemporaryDirectory(prefix="first_packet_checks_") as work:
        subprocess.run([
            str(javac), "-encoding", "UTF-8", "-source", "8", "-target", "8",
            "-d", work,
            str(BUNDLE / "patched/ExportFirstPacketFlags.java"),
            str(BUNDLE / "checks/ExportFirstPacketFlagsCheck.java"),
        ], check=True)
        result = subprocess.run([
            str(java), "-cp", work,
            "cic.cs.unb.ca.jnetpcap.ExportFirstPacketFlagsCheck",
        ], check=True, capture_output=True, text=True)
    print(result.stdout.strip())
    return result.stdout.strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args()
    root = args.project_root.resolve()
    source = root / "tools/CICFlowMeter-master"
    destination = root / "tools/CICFlowMeter-first-packet"
    manifest = json.loads((BUNDLE / "manifest.json").read_text(encoding="utf-8"))
    for name, expected in manifest["original_sources"].items():
        verify(source / PACKAGE / name, expected)
    for name, expected in manifest["patched_sources"].items():
        verify(BUNDLE / "patched" / name, expected)
    verify(BUNDLE / "checks/ExportFirstPacketFlagsCheck.java", manifest["checks_sha256"])
    if not (source / "gradlew.bat").is_file():
        raise ValueError("Original Gradle wrapper is missing")
    if args.check_only:
        print("SOURCE AND PATCH HASH CHECKS PASSED. No files changed.")
        return
    if destination.exists():
        raise FileExistsError(
            f"Destination already exists; nothing overwritten: {destination}"
        )
    java_checks = run_snapshot_checks()
    print("Creating separate exporter source copy...", flush=True)
    shutil.copytree(
        source, destination,
        ignore=shutil.ignore_patterns(".git", ".gradle", "build", "out", "logs"),
    )
    for name, expected in manifest["patched_sources"].items():
        target = destination / PACKAGE / name
        shutil.copyfile(BUNDLE / "patched" / name, target)
        verify(target, expected)
    # Check the original source remains identical and flow construction is intact.
    for name, expected in manifest["original_sources"].items():
        verify(source / PACKAGE / name, expected)
    verify(destination / PACKAGE / "FlowGenerator.java",
           manifest["original_sources"]["FlowGenerator.java"])
    report = {
        "status": "installed_in_separate_copy",
        "patch_version": manifest["patch_version"],
        "original_source": str(source), "patched_source": str(destination),
        "original_three_sources_unchanged": True,
        "flow_generator_unchanged": True,
        "snapshot_checks": java_checks,
        "model_or_preprocessor_modified": False,
        "full_exporter_build_performed": False,
        "full_dataset_compatibility_verified": False,
        "manifest": manifest,
    }
    (destination / "first_packet_patch_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    print("FIRST-PACKET METADATA PATCH INSTALLED")
    print(f"Build directory: {destination}")
    print("Next: .\\gradlew.bat distZip --stacktrace in that directory.")


if __name__ == "__main__":
    main()
