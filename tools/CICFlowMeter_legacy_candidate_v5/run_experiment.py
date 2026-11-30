"""Isolated V5 build plus short and long fixture audits; Windows/JDK 8."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path
from install_patch import install, HERE
from verify_fixture import verify
from verify_long import compare
from check_model_features import audit as audit_model_features
from context_experiment import prepare, verify_context


def sha(path):
    with Path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def run_logged(args, cwd, log_path):
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen([str(a) for a in args], cwd=cwd,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace")
        for line in process.stdout:
            print(line, end="", flush=True)
            log.write(line)
        if process.wait():
            raise RuntimeError(f"Command failed. See {log_path}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--project-root", default=r"D:\gnn-cyber-detection")
    parser.add_argument("--source")
    parser.add_argument("--runtime")
    args = parser.parse_args()
    if os.name != "nt":
        raise RuntimeError("This runner targets the user's existing Windows runtime.")
    root = Path(args.project_root).resolve()
    source = Path(args.source) if args.source else root / "tools/CICFlowMeter-first-packet"
    runtime = Path(args.runtime) if args.runtime else root / "tools/first_packet_runtime_20261030_105958_865/CICFlowMeter-4.0"
    java_home = os.environ.get("JAVA_HOME")
    if not java_home:
        raise RuntimeError("JAVA_HOME is not set. Open the PowerShell session configured for JDK 8.")
    java = Path(java_home) / "bin/java.exe"
    javac = Path(java_home) / "bin/javac.exe"
    base_jar = runtime / "lib/CICFlowMeter-4.0.jar"
    for path in (java, javac, base_jar, runtime / "lib/native/jnetpcap.dll"):
        if not path.is_file():
            raise FileNotFoundError(path)
    version = subprocess.run([str(javac), "-version"], capture_output=True, text=True, check=True)
    version_text = (version.stdout + version.stderr).strip()
    if "javac 1.8." not in version_text:
        raise RuntimeError(f"Use the existing JDK 8 for this experiment; found {version_text}")
    manifest = json.loads((HERE / "manifest.json").read_text())
    for name, expected in manifest["fixture_sha256"].items():
        if sha(HERE / "fixtures" / name) != expected:
            raise ValueError(f"Fixture integrity failure: {name}")
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    work = root / "artifacts/exporter_audit" / f"legacy_candidate_v5_{stamp}"
    work.mkdir(parents=True, exist_ok=False)
    print(f"Experiment directory: {work}", flush=True)
    context_pcap, context_references = prepare(root, work, HERE)
    candidate_source = install(source, work / "source")
    candidate_runtime = work / "runtime/CICFlowMeter-4.0"
    shutil.copytree(runtime, candidate_runtime, ignore=shutil.ignore_patterns("logs", "*.log"))
    classes = work / "classes"
    classes.mkdir()
    classpath = os.pathsep.join(str(p) for p in sorted((candidate_runtime / "lib").glob("*.jar")))
    # Compile only the three reviewed replacements against the existing runtime.
    # No Gradle/Maven download or wrapper JAR is needed.
    sources = [candidate_source / name for name in manifest["files"]]
    run_logged([javac, "-encoding", "UTF-8", "-source", "8", "-target", "8",
                "-classpath", classpath, "-d", classes] + sources,
               candidate_source, work / "compile.log")
    replacements = {p.relative_to(classes).as_posix(): p for p in classes.rglob("*.class")}
    for name in ("BasicFlow", "FlowGenerator", "PacketReader"):
        if f"cic/cs/unb/ca/jnetpcap/{name}.class" not in replacements:
            raise RuntimeError(f"Compiled class missing: {name}")
    jar = candidate_runtime / "lib/CICFlowMeter-4.0.jar"
    temporary = work / "CICFlowMeter-legacy-candidate.jar"
    with zipfile.ZipFile(jar) as old, zipfile.ZipFile(temporary, "x", zipfile.ZIP_DEFLATED) as new:
        if any(n.upper().startswith("META-INF/") and n.upper().endswith((".SF", ".RSA", ".DSA")) for n in old.namelist()):
            raise RuntimeError("Refusing to modify a signed JAR.")
        for item in old.infolist():
            if item.filename not in replacements:
                new.writestr(item, old.read(item.filename))
        for name, file in replacements.items():
            new.write(file, name)
    with zipfile.ZipFile(temporary) as check:
        if check.testzip() is not None:
            raise RuntimeError("Candidate JAR failed ZIP integrity check.")
    # Keep the copied original JAR untouched (it may be read-only on Windows).
    runtime_jars = [temporary] + [p for p in sorted((candidate_runtime / "lib").glob("*.jar")) if p != jar]
    classpath = os.pathsep.join(str(p) for p in runtime_jars)
    jar = temporary
    flow_dir = work / "flows"
    flow_dir.mkdir()
    pcap = HERE / "fixtures/endpoint_1031.pcap"
    provenance = {"profile": manifest["profile"], "javac": version_text,
                  "original_source": str(source), "original_runtime": str(runtime),
                  "original_runtime_jar_sha256": sha(base_jar), "candidate_jar_sha256": sha(jar),
                  "fixture_pcap_sha256": sha(pcap), "patched_files": manifest["files"],
                  "model_inference_performed": False, "existing_project_modified": False}
    (work / "experiment_manifest.json").write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    run_logged([java, "-Xmx1024m", f"-Djava.library.path={candidate_runtime / 'lib/native'}",
                "-cp", classpath, "cic.cs.unb.ca.ifm.Cmd", pcap, flow_dir],
               work, work / "export.log")
    csv_path = flow_dir / "endpoint_1031.pcap_Flow.csv"
    success = verify(csv_path, work / "candidate_comparison.json")
    references = json.loads((HERE / "fixtures/original_long_references.json").read_text(encoding="utf-8"))
    long_results = []
    for reference in references["records"]:
        name = reference["fixture"]
        if name == "udp_55421":
            continue
        out = work / "long_flows" / name
        out.mkdir(parents=True, exist_ok=False)
        run_logged([java, "-Xmx512m", f"-Djava.library.path={candidate_runtime / 'lib/native'}",
                    "-cp", classpath, "cic.cs.unb.ca.ifm.Cmd", HERE / "fixtures" / (name + ".pcap"), out],
                   work, work / (name + "_export.log"))
        result = compare(out / (name + ".pcap_Flow.csv"), reference)
        long_results.append(result)
        print(f"{name}: {result['status']}; mismatches={result.get('mismatch_count', 'unresolved alignment')}")
    report = {"status": "audit_complete", "profile": "legacy_candidate_v5",
              "candidate_jar_sha256": sha(jar), "records": long_results,
              "comparison_rtol": 1e-8, "comparison_atol": 1e-8,
              "full_exporter_compatibility_established": False,
              "model_inference_performed": False, "preprocessing_refitted": False,
              "note": "Subflow totals are an empirical compatibility profile. Bulk differences remain visible. UDP context is assessed separately; UDP windows retain the training -1 sentinel. These fixtures informed the candidate and are not independent generalization tests."}
    (work / "long_candidate_comparison.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    audit_model_features(root, work, HERE / "fixtures")
    context_out = work / "context_flows"
    context_out.mkdir()
    run_logged([java, "-Xmx512m", f"-Djava.library.path={candidate_runtime / 'lib/native'}",
                "-cp", classpath, "cic.cs.unb.ca.ifm.Cmd", context_pcap, context_out],
               work, work / "context_export.log")
    if "LEGACY_CONTEXT_MISSING" in (work / "context_export.log").read_text(encoding="utf-8"):
        raise RuntimeError("Native exporter encountered missing TCP context. See context_export.log")
    context_report = verify_context(root, work, context_out / (context_pcap.name + "_Flow.csv"), context_references)
    bundle = work / "candidate_v5_results.zip"
    files = [work / "experiment_manifest.json", work / "candidate_comparison.json",
             work / "long_candidate_comparison.json", work / "model_feature_comparison.json", work / "compile.log", work / "export.log"]
    files += list(flow_dir.glob("*.csv")) + list((work / "long_flows").rglob("*.csv"))
    files += list(work.glob("*_export.log"))
    files += list(context_out.glob("*.csv"))
    files += [work / "context_extraction_report.json", work / "context_references.json",
              work / "context_feature_comparison.json", context_pcap]
    with zipfile.ZipFile(bundle, "x", zipfile.ZIP_DEFLATED) as archive:
        for file in files:
            archive.write(file, file.relative_to(work))
    print("\nV5 FIXTURE AUDIT COMPLETE — not full compatibility approval")
    print(f"Upload this ZIP: {bundle}")
    return 0 if success else 1



if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"\nEXPERIMENT STOPPED: {error}", file=sys.stderr)
        sys.exit(1)
