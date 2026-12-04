"""Summarise cached core differences. Candidate pairs are hypotheses, not verified identities."""
import argparse,hashlib,json,sqlite3,sys,zipfile,time
from pathlib import Path
from decimal import Decimal
from collections import Counter,defaultdict
from datetime import datetime
EXPECTED="1359e10c6350fd7ba0e77df1e10a42ab424e42663e20177e2fcfdcd55d73008d"
FIELDS=("Flow Duration","Total Length of Fwd Packets","Total Length of Bwd Packets")
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def compare(a,b):
    a,b=json.loads(a),json.loads(b)
    if len(a)!=3 or len(b)!=3:raise ValueError("Unexpected core length")
    differences={}
    for name,x,y in zip(FIELDS,a,b):
        x,y=Decimal(x),Decimal(y)
        if not x.is_finite() or not y.is_finite():raise ValueError("Nonfinite core")
        if x!=y:differences[name]=str(y-x)
    return differences
def inspect(c):
    counts=Counter();patterns=Counter();labels=defaultdict(Counter);examples=defaultdict(list)
    start=time.monotonic()
    groups=c.execute("SELECT k,no,ne,nu FROM g WHERE nu>0 ORDER BY k")
    for ordinal,(k,no,ne,nu) in enumerate(groups,1):
        counts["groups_visited"]+=1
        if no==0 or ne==0:
            counts["groups_without_counterpart"]+=1
            continue
        if no!=1 or ne!=1:
            counts["multiple_record_groups"]+=1
            counts["unmatched_rows_in_multiple_record_groups"]+=nu
            continue
        rows=list(c.execute("SELECT side,record,core,unmatched,label,eligible FROM r INDEXED BY rk WHERE k=? ORDER BY side",(k,)))
        a=next(x for x in rows if x[0]=="original")
        b=next(x for x in rows if x[0]=="export")
        if len(rows)!=2:raise ValueError("Cache cardinality changed")
        if not a[3] or not b[3]:
            counts["singleton_groups_not_both_unmatched"]+=1
            continue
        differences=compare(a[2],b[2])
        pattern=" | ".join(differences) or "no_numeric_core_difference"
        patterns[pattern]+=1;labels[a[4]][pattern]+=1
        counts["both_unmatched_singleton_groups"]+=1
        if len(examples[pattern])<3:
            examples[pattern].append(dict(group_key=json.loads(k),original_record=a[1],
                export_record=b[1],reference_label=a[4],original_core=json.loads(a[2]),
                export_core=json.loads(b[2]),export_minus_original=differences,
                both_duration_eligible=bool(a[5] and b[5]),identity_validated=False))
        if ordinal%20000==0:
            print(f"Groups visited: {ordinal:,}; elapsed {time.monotonic()-start:.1f}s",flush=True)
    return dict(counts=dict(counts),patterns=dict(patterns),
                patterns_by_reference_label={k:dict(v) for k,v in labels.items()},
                examples=dict(examples),elapsed_seconds=round(time.monotonic()-start,3))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--audit-dir",type=Path,required=True);args=p.parse_args()
    audit=args.audit_dir.resolve();db=audit/"precision_candidates.sqlite";prior=audit/"precision_report.json"
    if not db.is_file() or not prior.is_file():raise FileNotFoundError("V2 audit cache/report missing")
    print("Checking reviewed cache fingerprint...",flush=True)
    if sha(db)!=EXPECTED:raise ValueError("Database differs from the reviewed completed scan")
    prior_hash=sha(prior);meta=json.loads(prior.read_text(encoding="utf-8-sig"))
    c=sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)
    c.execute("PRAGMA query_only=ON");c.execute("PRAGMA cache_size=-32768")
    try:result=inspect(c)
    finally:c.close()
    if result["counts"]["groups_visited"]!=134410:raise ValueError("Unexpected group census")
    if sha(db)!=EXPECTED or sha(prior)!=prior_hash:raise ValueError("Input changed during inspection")
    # Retrieve raw fields for only the selected examples, using existing primary-key lookup.
    source=Path(meta["source_comparison_directory"])/"comparison.sqlite"
    raw_status="source_database_not_found"
    if source.is_file():
        raw_status="selected_records_read_from_local_source; full_source_hash_not_recomputed"
        c=sqlite3.connect(source.resolve().as_uri()+"?mode=ro",uri=True)
        c.execute("PRAGMA query_only=ON")
        try:
            for items in result["examples"].values():
                for item in items:
                    for side in ("original","export"):
                        rec=item[side+"_record"]
                        rows=c.execute("SELECT raw FROM rows WHERE side=? AND record=?",(side,rec)).fetchall()
                        if len(rows)!=1:raise ValueError("Selected raw record missing/nonunique")
                        item[side+"_raw"]=json.loads(rows[0][0])
        finally:c.close()
    result.update(status="core_gap_inventory_complete",source_cache_sha256=EXPECTED,
        source_precision_report_sha256=prior_hash,raw_record_lookup=raw_status,
        core_field_order=list(FIELDS),selection_rule="First three singleton groups per exact numeric core difference pattern, sorted by cache key; not random.",
        limitations=["One original and one export in a group does not validate flow identity.",
            "Directed endpoints, protocol and packet counts are fixed by cache key. Duration and byte totals are compared numerically.",
            "Multiple-record groups are inventoried but not paired.",
            "No timestamps, labels or row order used to establish identity.",
            "No exporter correction, packet analysis, preprocessing refit or inference performed.",
            "Raw example source database is opened read-only but its full content hash is not reverified here."],
        input_modified=False,full_compatibility_established=False)
    out=audit.parent/("v7_tuesday_core_gaps_"+datetime.now().strftime("%Y%m%d_%H%M%S_%f"));out.mkdir(exist_ok=False)
    (out/"core_gap_report.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
    (out/"code_hashes.json").write_text(json.dumps({Path(__file__).name:sha(Path(__file__))},indent=2),encoding="utf-8")
    bundle=out/"v7_tuesday_core_gap_results.zip"
    with zipfile.ZipFile(bundle,"x",zipfile.ZIP_DEFLATED) as z:
        for n in ("core_gap_report.json","code_hashes.json"):z.write(out/n,n)
    print(json.dumps({"counts":result["counts"],"patterns":result["patterns"]},indent=2))
    print(f"Upload: {bundle}")
if __name__=="__main__":
    try:main()
    except Exception as exc:print(f"INSPECTION STOPPED: {exc}",file=sys.stderr);sys.exit(1)
