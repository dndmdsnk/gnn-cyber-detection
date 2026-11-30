"""Diagnostic precision intervals; never modifies exporter, model or reference data."""
import argparse,csv,gzip,hashlib,json,math,shutil,sqlite3,struct,sys,zipfile,time
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from datetime import datetime
from decimal import Decimal,InvalidOperation
from pathlib import Path
from verify_long import ALIASES
REPORT_SHA='1b4bed710a614b931f2271cf29b3d8439f765123117e33d65d47a2c515e75f3b'
PRE_SHA='9aa9347334324d48bed0cdd22249dea2c9f876c7798aec2de7d98b11c525b4d6'
DEFAULT='artifacts/exporter_audit/v7_full_tuesday_20261130_025550_615280'
CORE=['Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets']
def sha(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def scientific_interval(raw):
    raw=str(raw).strip();x=Decimal(raw)
    if not x.is_finite():raise ValueError('Nonfinite core field')
    # Only explicit scientific notation losing integer precision supports relaxation.
    if 'e' in raw.lower() and x.as_tuple().exponent>0:
        half=Decimal(1).scaleb(x.as_tuple().exponent)/2
        return x-half,x+half
    return x,x

def relation(original,export):
    try:
        a,b=Decimal(original),Decimal(export)
        if not a.is_finite() or not b.is_finite():return 'invalid_numeric'
        if a==b:return 'raw_equal'
        lo,hi=scientific_interval(original)
        if lo<=b<=hi and lo!=hi:return 'scientific_rounding_boundary' if b in (lo,hi) else 'scientific_rounding_interior'
        return 'outside_rounding_interval'
    except (InvalidOperation,ValueError,TypeError):return 'invalid_numeric'

def prepare_lookup(src):
    # Index temporary copies: never create indexes in the reviewed database.
    print('Building temporary signature indexes (source stays read-only)...',flush=True)
    src.execute('PRAGMA query_only=OFF')
    src.execute('PRAGMA temp_store=FILE')
    src.execute('CREATE TEMP TABLE audit_keys(side,record,sig,eligible)')
    batch=[]; n=0
    for row in src.execute('SELECT side,record,sig,eligible FROM main.rows'):
        batch.append(row); n+=1
        if len(batch)==10000:
            src.executemany('INSERT INTO audit_keys VALUES(?,?,?,?)',batch);batch=[]
            if n%100000==0:print(f'  Signature rows: {n:,}',flush=True)
    if batch:src.executemany('INSERT INTO audit_keys VALUES(?,?,?,?)',batch)
    src.execute('CREATE INDEX temp.audit_key_idx ON audit_keys(side,sig)')
    src.execute('CREATE TEMP TABLE audit_groups AS SELECT sig,no,ne FROM main.groups')
    src.execute('CREATE INDEX temp.audit_group_idx ON audit_groups(sig)')
    src.commit()
    print(f'Temporary indexes ready: {n:,} rows',flush=True)

def classify_pairs(src,out,names):
    counts=Counter();fields=defaultdict(Counter);labels=defaultdict(Counter);samples=defaultdict(list)
    q="""SELECT a.record,b.record,a.raw,b.raw,a.vec,b.vec
    FROM temp.audit_keys ka
    JOIN temp.audit_groups g ON ka.sig=g.sig AND g.no=1 AND g.ne=1
    JOIN temp.audit_keys kb ON kb.sig=ka.sig AND kb.side='export' AND kb.eligible=1
    JOIN main.rows a ON a.side=ka.side AND a.record=ka.record
    JOIN main.rows b ON b.side=kb.side AND b.record=kb.record
    WHERE ka.side='original' AND ka.eligible=1 ORDER BY ka.record"""
    with gzip.open(out/'strict_precision_pairs.csv.gz','wt',encoding='utf8',newline='') as f:
        w=csv.writer(f);w.writerow(['original_record','export_record','reference_label','classification','mismatching_features','outside_or_unexplained_features'])
        for nr,nc,ra,rb,va,vb in src.execute(q):
            a,b=json.loads(ra),json.loads(rb);label=a.get('Label','');different=[];remaining=[];boundary=False
            for name,u,v in zip(names,struct.unpack('<75f',va),struct.unpack('<75f',vb)):
                if math.isclose(u,v,rel_tol=1e-6,abs_tol=1e-6):continue
                different.append(name);base=name.removesuffix('__missing')
                r=relation(a.get(base,''),b.get(ALIASES.get(base,base),''));fields[name][r]+=1
                if r not in ('scientific_rounding_interior','scientific_rounding_boundary'):remaining.append(name)
                if r=='scientific_rounding_boundary':boundary=True
            status='within_original_feature_tolerance' if not different else 'remaining_differences' if remaining else 'rounding_consistent_with_boundary' if boundary else 'rounding_consistent_interior'
            counts[status]+=1;labels[label][status]+=1
            if sum(counts.values())%10000==0:print(f'  Strict pairs: {sum(counts.values()):,} / 308,017',flush=True)
            w.writerow([nr,nc,label,status,'|'.join(different),'|'.join(remaining)])
            if remaining:
                for feature in remaining:
                    key=label+' | '+feature
                    if len(samples[key])<2:samples[key].append({'original_record':nr,'export_record':nc,'original':a,'export':b,'reason':feature})
    (out/'structural_fixture_candidates.json').write_text(json.dumps(samples,indent=2),encoding='utf8')
    return {'pair_classifications':counts,'by_reference_label':labels,'feature_classifications':fields,'fixture_selection':'First two records per label and remaining feature; duplicates across categories retained. No packets extracted.'}

def candidate_audit(src,out,max_product,max_groups=10000,max_comparisons=2000000):
    dst=sqlite3.connect(out/'precision_candidates.sqlite');dst.execute('PRAGMA cache_size=-32768');dst.execute('PRAGMA temp_store=FILE')
    dst.execute('CREATE TABLE r(side,record,k,core,unmatched,label,eligible,PRIMARY KEY(side,record))')
    census=defaultdict(Counter);batch=[]
    q='SELECT a.side,a.record,a.sig,a.raw,a.eligible,g.no,g.ne FROM rows a LEFT JOIN temp.audit_groups g ON g.sig=a.sig'
    indexed=0
    for side,n,sig,raw,eligible,no,ne in src.execute(q):
        indexed+=1
        if indexed%25000==0:print(f'  Candidate index rows: {indexed:,} / 891,817',flush=True)
        if sig is None:continue
        a=json.loads(raw);s=json.loads(sig);unmatched=int(not no or not ne);core=[a[ALIASES.get(f,f) if side=='export' else f] for f in CORE]
        if unmatched:
            for field,value in zip(CORE,core):
                lo,hi=scientific_interval(value);census[side+' | '+field]['unmatched_rows']+=1
                if lo!=hi:census[side+' | '+field]['scientific_integer_precision_loss']+=1
        # Exact directed endpoints/protocol AND exact packet counts. Duration/bytes use intervals later.
        k=json.dumps(s[:5]+s[6:8],separators=(',',':'))
        batch.append((side,n,k,json.dumps([core[0],core[3],core[4]]),unmatched,a.get('Label','') if side=='original' else '',eligible))
        if len(batch)==2000:dst.executemany('INSERT INTO r VALUES(?,?,?,?,?,?,?)',batch);batch=[]
    if batch:dst.executemany('INSERT INTO r VALUES(?,?,?,?,?,?,?)',batch)
    dst.execute('CREATE INDEX rk ON r(k,side)');dst.execute("CREATE TABLE g AS SELECT k,SUM(side='original') no,SUM(side='export') ne,SUM(unmatched) nu FROM r GROUP BY k");dst.commit()
    stats=Counter();labels=Counter();examples=[]
    budget_used=0
    total_groups=dst.execute('SELECT COUNT(*) FROM g WHERE nu>0').fetchone()[0]
    print(f'Candidate groups: {total_groups:,}; group budget={max_groups:,}; comparison budget={max_comparisons:,}',flush=True)
    with gzip.open(out/'precision_candidate_pairs.csv.gz','wt',encoding='utf8',newline='') as f, gzip.open(out/'unassessed_groups.csv.gz','wt',encoding='utf8',newline='') as sf:
        w=csv.writer(f);w.writerow(['original_record','export_record','reference_label','both_duration_eligible','touches_rounding_boundary','identity_validated'])
        sw=csv.writer(sf);sw.writerow(['key','original_rows','export_rows','unmatched_rows','reason'])
        for ordinal,(k,no,ne,nu) in enumerate(dst.execute('SELECT k,no,ne,nu FROM g WHERE nu>0 ORDER BY k'),1):
            if ordinal%1000==0:print(f'  Groups visited: {ordinal:,}/{total_groups:,}; assessed: {stats["groups_examined"]:,}',flush=True)
            if not no or not ne:
                stats['unmatched_rows_without_exact_endpoint_packetcount_counterpart']+=nu;continue
            if no*ne>max_product:
                stats['groups_skipped_product_limit']+=1;stats['unmatched_rows_in_skipped_groups']+=nu;sw.writerow([k,no,ne,nu,'comparison_product_limit']);continue
            if stats['groups_examined']>=max_groups or budget_used+no*ne>max_comparisons:
                stats['groups_skipped_run_budget']+=1;stats['unmatched_rows_in_budget_skipped_groups']+=nu
                sw.writerow([k,no,ne,nu,'run_budget_limit']);continue
            budget_used+=no*ne
            aa=list(dst.execute("SELECT record,core,unmatched,label,eligible FROM r WHERE k=? AND side='original' ORDER BY record",(k,)))
            bb=list(dst.execute("SELECT record,core,unmatched,label,eligible FROM r WHERE k=? AND side='export' ORDER BY record",(k,)))
            values=[tuple(Decimal(v) for v in json.loads(b[1])) for b in bb]
            ordered=sorted((v[0],j) for j,v in enumerate(values));durations=[x[0] for x in ordered]
            da=Counter();db=Counter();first={};bound={}
            for i,a in enumerate(aa):
                intervals=[scientific_interval(v) for v in json.loads(a[1])]
                lo0,hi0=intervals[0]
                for _,j in ordered[bisect_left(durations,lo0):bisect_right(durations,hi0)]:
                    vals=values[j]
                    if all(lo<=v<=hi for (lo,hi),v in zip(intervals,vals)):
                        da[i]+=1;db[j]+=1;first[i]=j
                        bound[i]=any(lo!=hi and v in (lo,hi) for (lo,hi),v in zip(intervals,vals))
            stats['groups_examined']+=1
            for i,a in enumerate(aa):
                if not a[2]:continue
                if not da[i]:stats['original_unmatched_without_interval_candidate']+=1;continue
                j=first[i];b=bb[j]
                if da[i]!=1 or db[j]!=1:stats['original_unmatched_ambiguous_interval_candidates']+=1;continue
                if not b[2]:stats['original_unmatched_candidate_already_strict_matched_or_ambiguous']+=1;continue
                stats['mutually_unique_exploratory_pairs']+=1;labels[a[3]]+=1
                w.writerow([a[0],b[0],a[3],bool(a[4] and b[4]),bound[i],False])
                if len(examples)<20:examples.append({'original_record':a[0],'export_record':b[0],'reference_label':a[3],'original_duration_fwdbytes_bwdbytes':json.loads(a[1]),'export_duration_fwdbytes_bwdbytes':json.loads(b[1])})
    dst.close()
    return {'unmatched_core_precision_inventory':census,'candidate_statistics':stats,'candidate_labels':labels,'first_twenty_candidates':examples,'max_pair_comparisons_per_group':max_product,'max_groups':max_groups,'max_comparisons':max_comparisons,'comparison_products_reserved':budget_used,'candidate_coverage_complete':not(stats['groups_skipped_run_budget'] or stats['groups_skipped_product_limit'])}

def main():
    p=argparse.ArgumentParser();p.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'));p.add_argument('--comparison-dir',type=Path);p.add_argument('--max-group-product',type=int,default=250000);p.add_argument('--max-groups',type=int,default=10000);p.add_argument('--max-comparisons',type=int,default=2000000);args=p.parse_args()
    if min(args.max_group_product,args.max_groups,args.max_comparisons)<1:raise ValueError('Group product limit must be positive')
    root=args.project_root.resolve()
    if args.comparison_dir:work=args.comparison_dir if args.comparison_dir.is_absolute() else root/args.comparison_dir
    else:
        found=[f.parent for f in (root/DEFAULT).glob('comparison_*/full_tuesday_comparison.json') if sha(f)==REPORT_SHA]
        if len(found)!=1:raise ValueError('Specify --comparison-dir for the reviewed Tuesday comparison')
        work=found[0]
    report=work/'full_tuesday_comparison.json';pre=root/'artifacts/preprocessing/numeric_preprocessor.json';dbpath=work/'comparison.sqlite'
    if sha(report)!=REPORT_SHA or sha(pre)!=PRE_SHA:raise ValueError('Reviewed input hash differs')
    if shutil.disk_usage(work).free<3*1024**3:raise ValueError('Need 3 GiB free disk space')
    print('Fingerprinting source database...',flush=True);dbsha=sha(dbpath)
    out=root/'artifacts/exporter_audit'/('v7_tuesday_precision_v2_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    print(f'Output: {out}',flush=True)
    src=sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro',uri=True);src.execute('PRAGMA query_only=ON');src.execute('PRAGMA cache_size=-32768')
    try:
        counts=dict(src.execute('SELECT side,COUNT(*) FROM rows GROUP BY side'))
        if counts!={'original':445909,'export':445908}:raise ValueError('Wrong source row counts')
        prepare_lookup(src)
        print('Classifying strict-pair differences...',flush=True);r=classify_pairs(src,out,json.loads(pre.read_text())['output_features'])
        c=r['pair_classifications']
        if sum(c.values())!=308017 or c.get('remaining_differences',0)!=402 or c.get('rounding_consistent_interior',0)+c.get('rounding_consistent_with_boundary',0)!=34709:raise ValueError('Strict results disagree with reviewed diagnostics')
        print('Inspecting core precision and exploratory interval candidates...',flush=True);r.update(candidate_audit(src,out,args.max_group_product,args.max_groups,args.max_comparisons))
    finally:src.close()
    if sha(dbpath)!=dbsha or sha(report)!=REPORT_SHA or sha(pre)!=PRE_SHA:raise ValueError('Source changed during audit')
    r.update(status='precision_diagnostic_complete' if r['candidate_coverage_complete'] else 'precision_diagnostic_partial_candidates',source_database_sha256=dbsha,source_report_sha256=REPORT_SHA,preprocessor_sha256=PRE_SHA,source_comparison_directory=str(work),
      limitations=['Scientific-notation intervals are a rounding hypothesis, not proof of historical serialization. Boundaries include either tie convention.','Only positive decimal exponents in explicit scientific notation are relaxed. Plain integer fields stay exact.','Exploratory matching keeps directed endpoints, protocol and packet counts exact. Duration and byte totals use original precision intervals.','Uniqueness checked against all rows in each assessed group; no greedy pairing, labels/timestamps/row order not used for matching.','Budget-skipped and large groups are explicitly unassessed. No claim of exhaustive matching when groups are skipped.','Candidate identity is not validated and candidate pairs do not replace strict benchmark pairs.','Packet-count precision loss, if present, is reported but not relaxed.','No packet extraction, timestamp alignment, model inference or preprocessing refit performed.'],input_modified=False,full_compatibility_established=False)
    (out/'precision_report.json').write_text(json.dumps(r,indent=2),encoding='utf8')
    (out/'code_hashes.json').write_text(json.dumps({f.name:sha(f) for f in Path(__file__).parent.glob('*.py')},indent=2))
    bundle=out/'v7_tuesday_precision_v2_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for name in ['precision_report.json','strict_precision_pairs.csv.gz','precision_candidate_pairs.csv.gz','unassessed_groups.csv.gz','structural_fixture_candidates.json','code_hashes.json']:z.write(out/name,name)
    print('PRECISION AUDIT COMPLETE');print(json.dumps(r['pair_classifications'],indent=2));print(json.dumps(r['candidate_statistics'],indent=2));print(f'Upload: {bundle}')
if __name__=='__main__':
    try:main()
    except Exception as e:print(f'AUDIT STOPPED: {e}',file=sys.stderr);sys.exit(1)
