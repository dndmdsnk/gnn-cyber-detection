"""Read-only reassessment of a completed V2 candidate cache; no PCAP/model access."""
import argparse
import csv
import gzip
import hashlib
import json
import sqlite3
import sys
import time
import zipfile
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import datetime
from decimal import Decimal
from pathlib import Path

EXPECTED_SOURCE_REPORT = "1b4bed710a614b931f2271cf29b3d8439f765123117e33d65d47a2c515e75f3b"
EXPECTED_COUNTS = {
    "within_original_feature_tolerance": 272906,
    "remaining_differences": 402,
    "rounding_consistent_interior": 34451,
    "rounding_consistent_with_boundary": 258,
}

def sha(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def interval(raw):
    value = Decimal(str(raw).strip())
    if not value.is_finite():
        raise ValueError("Nonfinite core value")
    if "e" in str(raw).lower() and value.as_tuple().exponent > 0:
        half = Decimal(1).scaleb(value.as_tuple().exponent) / 2
        return value-half, value+half
    return value, value

def matches(aa, bb):
    """Row shape: record, core JSON [duration,fwdbytes,bwdbytes], unmatched,label,eligible.
    Include ALL rows in group for reciprocal uniqueness, not just unmatched rows.
    """
    values = [tuple(Decimal(v) for v in json.loads(b[1])) for b in bb]
    if any(len(v) != 3 or not all(x.is_finite() for x in v) for v in values):
        raise ValueError("Invalid export core")
    ordered = sorted((v[0], j) for j, v in enumerate(values))
    durations = [v[0] for v in ordered]
    da, db, first, boundaries = Counter(), Counter(), {}, {}
    for i, a in enumerate(aa):
        bounds = [interval(v) for v in json.loads(a[1])]
        if len(bounds) != 3:
            raise ValueError("Invalid original core")
        lo0, hi0 = bounds[0]
        for _, j in ordered[bisect_left(durations, lo0):bisect_right(durations, hi0)]:
            vals = values[j]
            if all(lo <= v <= hi for (lo, hi), v in zip(bounds, vals)):
                da[i] += 1
                db[j] += 1
                first[i] = j
                boundaries[i] = any(lo != hi and v in (lo, hi)
                                    for (lo, hi), v in zip(bounds, vals))
    counts, pairs = Counter(), []
    for i, a in enumerate(aa):
        if not a[2]:
            continue
        if not da[i]:
            counts["original_unmatched_without_interval_candidate"] += 1
            continue
        j = first[i]
        b = bb[j]
        if da[i] != 1 or db[j] != 1:
            counts["original_unmatched_ambiguous_interval_candidates"] += 1
        elif not b[2]:
            counts["original_unmatched_candidate_already_strict_matched_or_ambiguous"] += 1
        else:
            counts["mutually_unique_exploratory_pairs"] += 1
            pairs.append([a[0], b[0], a[3], bool(a[4] and b[4]),
                          boundaries[i], False])
    return counts, pairs

def assess(conn, out, max_product, max_comparisons, max_seconds):
    stats, labels = Counter(), Counter()
    total = conn.execute("SELECT COUNT(*) FROM g WHERE nu>0").fetchone()[0]
    started, reserved, last_log = time.monotonic(), 0, time.monotonic()
    with gzip.open(out/"precision_candidate_pairs.csv.gz", "wt", encoding="utf-8", newline="") as f, gzip.open(out/"unassessed_groups.csv.gz", "wt", encoding="utf-8", newline="") as sf:
        w, sw = csv.writer(f), csv.writer(sf)
        w.writerow(["original_record","export_record","reference_label",
                    "both_duration_eligible","touches_rounding_boundary","identity_validated"])
        sw.writerow(["key","original_rows","export_rows","unmatched_rows","reason"])
        for ordinal, (key, no, ne, nu) in enumerate(conn.execute(
                "SELECT k,no,ne,nu FROM g WHERE nu>0 ORDER BY k"), 1):
            stats["groups_visited"] += 1
            reason = None
            if not no or not ne:
                stats["groups_without_counterpart"] += 1
                stats["unmatched_rows_without_exact_endpoint_packetcount_counterpart"] += nu
            else:
                if no*ne > max_product:
                    reason = "comparison_product_limit"
                elif reserved + no*ne > max_comparisons:
                    reason = "comparison_budget"
                elif time.monotonic()-started > max_seconds:
                    reason = "time_budget"
                if reason:
                    stats["groups_skipped"] += 1
                    stats["unmatched_rows_in_skipped_groups"] += nu
                    stats["groups_skipped_"+reason] += 1
                    sw.writerow([key,no,ne,nu,reason])
                else:
                    reserved += no*ne
                    aa = list(conn.execute("SELECT record,core,unmatched,label,eligible FROM r INDEXED BY rk WHERE k=? AND side='original' ORDER BY record",(key,)))
                    bb = list(conn.execute("SELECT record,core,unmatched,label,eligible FROM r INDEXED BY rk WHERE k=? AND side='export' ORDER BY record",(key,)))
                    if len(aa) != no or len(bb) != ne:
                        raise ValueError("Cache group cardinality differs from indexed rows")
                    counts, pairs = matches(aa, bb)
                    stats.update(counts)
                    stats["groups_examined"] += 1
                    w.writerows(pairs)
                    labels.update(p[2] for p in pairs)
            now = time.monotonic()
            if ordinal % 5000 == 0 or now-last_log >= 5 or ordinal == total:
                print(f"Groups: {ordinal:,}/{total:,}; assessed: {stats['groups_examined']:,}; skipped: {stats['groups_skipped']:,}; candidates: {stats['mutually_unique_exploratory_pairs']:,}; elapsed: {now-started:.0f}s", flush=True)
                last_log = now
    return dict(candidate_statistics=dict(stats), candidate_labels=dict(labels),
                candidate_coverage_complete=stats["groups_skipped"] == 0,
                total_candidate_groups=total, comparison_products_reserved=reserved,
                elapsed_seconds=round(time.monotonic()-started, 3))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--audit-dir", type=Path, required=True)
    parser.add_argument("--max-group-product", type=int, default=250000)
    parser.add_argument("--max-comparisons", type=int, default=10000000)
    parser.add_argument("--max-seconds", type=int, default=1800)
    args = parser.parse_args()
    if min(args.max_group_product,args.max_comparisons,args.max_seconds) < 1:
        raise ValueError("All budgets must be positive")
    audit = args.audit_dir.resolve()
    db = audit/"precision_candidates.sqlite"
    previous = audit/"precision_report.json"
    if not db.is_file() or not previous.is_file():
        raise FileNotFoundError("Both precision_candidates.sqlite and precision_report.json are required")
    prior = json.loads(previous.read_text(encoding="utf-8-sig"))
    if prior.get("source_report_sha256") != EXPECTED_SOURCE_REPORT or prior.get("pair_classifications") != EXPECTED_COUNTS:
        raise ValueError("This is not the reviewed Tuesday V2 audit")
    print("Checking cached database (read-only)...", flush=True)
    before, report_hash = sha(db), sha(previous)
    out = audit.parent/("v7_tuesday_cached_candidates_v2_"+datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    conn = sqlite3.connect(db.as_uri()+"?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA cache_size=-32768")
        if conn.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise ValueError("SQLite quick check failed")
        for table, needed in [("r",{"side","record","k","core","unmatched","label","eligible"}),
                              ("g",{"k","no","ne","nu"})]:
            cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if not needed <= cols:
                raise ValueError(f"Unexpected {table} schema")
        indices = list(conn.execute("PRAGMA index_list(r)"))
        if not any(i[1] == "rk" and [x[2] for x in conn.execute('PRAGMA index_info("'+str(i[1]).replace('"','""')+'")')][:2] == ["k","side"] for i in indices):
            raise ValueError("Required (k,side) index missing; refusing an unindexed scan")
        unmatched = dict(conn.execute("SELECT side,SUM(unmatched) FROM r GROUP BY side"))
        census = prior["unmatched_core_precision_inventory"]
        expected = {s:census[s+" | Flow Duration"]["unmatched_rows"] for s in ("original","export")}
        if unmatched != expected:
            raise ValueError(f"Cache does not match reviewed unmatched counts: {unmatched}")
        group_sum = conn.execute("SELECT SUM(nu) FROM g").fetchone()[0]
        if group_sum != sum(unmatched.values()):
            raise ValueError("Cache group census mismatch")
        out.mkdir(exist_ok=False)
        print(f"Output: {out}", flush=True)
        plans = {}
        for side in ("original", "export"):
            query = "SELECT record,core,unmatched,label,eligible FROM r INDEXED BY rk WHERE k=? AND side=? ORDER BY record"
            plan = conn.execute("EXPLAIN QUERY PLAN "+query, ("example", side)).fetchall()
            plans[side] = [str(x[3]) for x in plan]
            if not any("rk" in str(x[3]) and "k=?" in str(x[3]) for x in plan):
                raise ValueError("Expected group-key index lookup was not selected")
        print("Verified indexed group lookup for both sides.", flush=True)
        result = assess(conn,out,args.max_group_product,args.max_comparisons,args.max_seconds)
    finally:
        conn.close()
    if sha(db) != before or sha(previous) != report_hash:
        raise RuntimeError("Input changed while audit ran; outputs are not approved")
    result.update(
        status="candidate_scan_complete" if result["candidate_coverage_complete"] else "candidate_scan_partial",
        source_audit_directory=str(audit), source_cache_sha256=before,
        query_plans=plans, implementation_version="cached_candidates_v2_indexed",
        source_precision_report_sha256=report_hash,
        source_database_sha256=prior["source_database_sha256"],
        strict_pair_classifications_from_prior_report=prior["pair_classifications"],
        strict_pairs_recomputed=False, cache_provenance="Schema and census checked against reviewed report; cache was not regenerated from original database.",
        max_group_product=args.max_group_product,max_comparisons=args.max_comparisons,
        max_seconds=args.max_seconds, input_modified=False,
        full_compatibility_established=False, model_inference_performed=False,
        limitations=prior["limitations"]+[
            "This scan reassesses all cached candidate groups, including the previously assessed groups.",
            "Complete means all cached groups were handled within the stated matching rule; it does not validate flow identity or exporter compatibility.",
            "The 402 strict-pair differences are not repaired by this scan.",
            "Time budget is checked between groups; validation and final hashing are outside that budget."])
    (out/"cached_candidate_report.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    (out/"code_hashes.json").write_text(json.dumps({Path(__file__).name:sha(Path(__file__))},indent=2),encoding="utf-8")
    bundle = out/"v7_tuesday_cached_candidate_v2_results.zip"
    with zipfile.ZipFile(bundle,"x",zipfile.ZIP_DEFLATED) as z:
        for name in ["cached_candidate_report.json","precision_candidate_pairs.csv.gz","unassessed_groups.csv.gz","code_hashes.json"]:
            z.write(out/name,name)
    print(json.dumps(result["candidate_statistics"],indent=2))
    print(f"Status: {result['status']}")
    print(f"Upload this ZIP: {bundle}")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("Stopped by user. Source database is unchanged; partial outputs must not be treated as complete.",file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"AUDIT STOPPED: {exc}",file=sys.stderr)
        sys.exit(1)
