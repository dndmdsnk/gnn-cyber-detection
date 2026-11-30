"""Read-only Tuesday comparison diagnostics. Relaxed candidates are not validated pairs."""
import argparse, csv, gzip, hashlib, json, math, shutil, sqlite3, struct, sys, zipfile
from collections import Counter, defaultdict
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path
from verify_long import ALIASES
REPORT_SHA='1b4bed710a614b931f2271cf29b3d8439f765123117e33d65d47a2c515e75f3b'
PRE_SHA='9aa9347334324d48bed0cdd22249dea2c9f876c7798aec2de7d98b11c525b4d6'
DEFAULT='artifacts/exporter_audit/v7_full_tuesday_20261130_025550_615280'

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''): h.update(block)
    return h.hexdigest()

def relaxed_key(sig):
    x=json.loads(sig)
    if len(x)!=10: raise ValueError('Unexpected signature schema')
    return json.dumps(x[:5]+x[6:],separators=(',',':'))

def delta(a,b):
    try:
        x,y=Decimal(a),Decimal(b)
        if not x.is_finite() or not y.is_finite(): return None
        return y-x
    except (InvalidOperation,TypeError,ValueError): return None

def bucket(d):
    n=abs(d)
    return 'zero' if n==0 else '<=1' if n<=1 else '<=10' if n<=10 else '<=100' if n<=100 else '<=1000' if n<=1000 else '>1000'

def build_index(src,dst):
    dst.execute('CREATE TABLE candidates(side TEXT, record INTEGER, k TEXT, sig TEXT, unmatched INTEGER, PRIMARY KEY(side,record))')
    batch=[]
    q='SELECT r.side,r.record,r.sig,g.no,g.ne FROM rows r LEFT JOIN groups g ON g.sig=r.sig'
    counts=Counter()
    for side,record,sig,no,ne in src.execute(q):
        counts[side]+=1
        if sig is None: continue
        batch.append((side,record,relaxed_key(sig),sig,int(not no or not ne)))
        if len(batch)==2000: dst.executemany('INSERT INTO candidates VALUES(?,?,?,?,?)',batch);batch=[]
    if batch: dst.executemany('INSERT INTO candidates VALUES(?,?,?,?,?)',batch)
    dst.execute('CREATE INDEX candidate_key ON candidates(k,side)')
    dst.execute("CREATE TABLE cardinality AS SELECT k,SUM(side='original') no,SUM(side='export') ne FROM candidates GROUP BY k")
    dst.execute('CREATE UNIQUE INDEX cardinality_key ON cardinality(k)');dst.commit()
    return dict(counts)

def diagnostics(src,work,config, expected_rows=None, expected_pairs=None):
    expected_rows = expected_rows or {"export":445908,"original":445909}
    expected_pairs = expected_pairs or {"valid_unique_pairs":308017,"pairs_with_model_feature_mismatches":35111}
    dst=sqlite3.connect(work/'diagnostic_index.sqlite')
    dst.execute('PRAGMA cache_size=-32768');dst.execute('PRAGMA temp_store=FILE')
    counts=build_index(src,dst)
    if counts!=expected_rows: raise ValueError(f'Wrong Tuesday DB row counts: {counts}')
    relaxed=Counter();bylabel=defaultdict(Counter);duration=defaultdict(Counter)
    samples=defaultdict(list)
    with gzip.open(work/'relaxed_duration_candidates.csv.gz','wt',encoding='utf-8',newline='') as h:
        w=csv.writer(h);w.writerow(['original_record','export_record','reference_label','original_duration','export_duration','export_minus_original_us','identity_validated'])
        q="""SELECT a.record,b.record FROM candidates a JOIN cardinality g ON g.k=a.k
        JOIN candidates b ON b.k=a.k AND b.side='export'
        WHERE a.side='original' AND g.no=1 AND g.ne=1 AND a.unmatched=1 AND b.unmatched=1 ORDER BY a.record"""
        for nr,nc in dst.execute(q):
            a=json.loads(src.execute("SELECT raw FROM rows WHERE side='original' AND record=?",(nr,)).fetchone()[0])
            b=json.loads(src.execute("SELECT raw FROM rows WHERE side='export' AND record=?",(nc,)).fetchone()[0])
            label=a.get('Label','');d=delta(a['Flow Duration'],b['Flow Duration'])
            relaxed['exploratory_one_to_one_candidates']+=1;bylabel[label]['duration_relaxed_candidates']+=1
            duration[label][bucket(d) if d is not None else 'invalid']+=1
            w.writerow([nr,nc,label,a['Flow Duration'],b['Flow Duration'],str(d),False])
            if len(samples['relaxed:'+label])<8: samples['relaxed:'+label].append({'original_record':nr,'export_record':nc,'original':a,'export':b})
    for side in ('original','export'):
        relaxed[side+'_unmatched_in_ambiguous_relaxed_groups']=dst.execute('SELECT COUNT(*) FROM candidates a JOIN cardinality g ON a.k=g.k WHERE side=? AND unmatched=1 AND g.no>0 AND g.ne>0 AND (g.no<>1 OR g.ne<>1)',(side,)).fetchone()[0]
        relaxed[side+'_unmatched_without_relaxed_counterpart']=dst.execute('SELECT COUNT(*) FROM candidates a JOIN cardinality g ON a.k=g.k WHERE side=? AND unmatched=1 AND (g.no=0 OR g.ne=0)',(side,)).fetchone()[0]
        relaxed[side+'_unmatched_with_nonunmatched_counterpart']=dst.execute("SELECT COUNT(*) FROM candidates a JOIN cardinality g ON a.k=g.k JOIN candidates b ON b.k=a.k AND b.side<>a.side WHERE a.side=? AND a.unmatched=1 AND g.no=1 AND g.ne=1 AND b.unmatched=0",(side,)).fetchone()[0]
    dst.close()
    fields=defaultdict(Counter);pairs=Counter();max_abs=defaultdict(float)
    query="""SELECT a.record,b.record,a.raw,b.raw,a.vec,b.vec FROM rows a
    JOIN groups g ON a.sig=g.sig AND g.no=1 AND g.ne=1
    JOIN rows b ON b.sig=a.sig AND b.side='export'
    WHERE a.side='original' AND a.eligible=1 AND b.eligible=1 ORDER BY a.record"""
    with gzip.open(work/'strict_pair_feature_deltas.csv.gz','wt',encoding='utf-8',newline='') as h:
        w=csv.writer(h);w.writerow(['original_record','export_record','reference_label','feature','original_raw','export_raw','raw_delta','original_transformed','export_transformed'])
        for nr,nc,ra,rb,va,vb in src.execute(query):
            x,y=struct.unpack('<75f',va),struct.unpack('<75f',vb)
            different=[(name,u,v) for name,u,v in zip(config['output_features'],x,y) if not math.isclose(u,v,rel_tol=1e-6,abs_tol=1e-6)]
            pairs['valid_unique_pairs']+=1
            if not different: continue
            pairs['pairs_with_model_feature_mismatches']+=1
            a,b=json.loads(ra),json.loads(rb);label=a.get('Label','')
            bylabel[label]['strict_pairs_with_feature_mismatches']+=1
            for name,u,v in different:
                base=name.removesuffix('__missing');av=a.get(base,'');bv=b.get(ALIASES.get(base,base),'');d=delta(av,bv)
                f=fields[name];f['mismatch_pairs']+=1;f['raw_delta_'+(bucket(d) if d is not None else 'invalid')]+=1
                if d is not None:
                    max_abs[name]=max(max_abs[name],float(abs(d)))
                    f['export_above' if d>0 else 'export_below' if d<0 else 'raw_equal']+=1
                w.writerow([nr,nc,label,name,av,bv,str(d),u,v])
            key='strict:'+label
            if len(samples[key])<8: samples[key].append({'original_record':nr,'export_record':nc,'mismatching_features':[x[0] for x in different],'original':a,'export':b})
    if pairs!=expected_pairs: raise ValueError(f'DB differs from reviewed comparison: {pairs}')
    (work/'representative_records.json').write_text(json.dumps(samples,indent=2),encoding='utf-8')
    return {'strict_pair_counts':pairs,'relaxed_matching':relaxed,'by_reference_label':bylabel,'duration_delta_buckets_us':duration,'feature_delta_counts':fields,'maximum_absolute_raw_delta':max_abs}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'));p.add_argument('--comparison-dir',type=Path);args=p.parse_args()
    root=args.project_root.resolve()
    if args.comparison_dir:
        work=args.comparison_dir if args.comparison_dir.is_absolute() else root/args.comparison_dir
    else:
        matches=[f.parent for f in (root/DEFAULT).glob('comparison_*/full_tuesday_comparison.json') if sha(f)==REPORT_SHA]
        if len(matches)!=1: raise ValueError('Need exactly one reviewed comparison; specify --comparison-dir')
        work=matches[0]
    report=work/'full_tuesday_comparison.json';dbpath=work/'comparison.sqlite';pre=root/'artifacts/preprocessing/numeric_preprocessor.json'
    if sha(report)!=REPORT_SHA or sha(pre)!=PRE_SHA: raise ValueError('Reviewed report or frozen preprocessor hash differs')
    if not dbpath.is_file(): raise FileNotFoundError(dbpath)
    if shutil.disk_usage(work).free<3*1024**3: raise ValueError('At least 3 GiB free space required')
    print('Fingerprinting existing comparison database...',flush=True);before=sha(dbpath)
    out=root/'artifacts/exporter_audit'/('v7_tuesday_diagnostics_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    print(f'Diagnostic output: {out}',flush=True)
    src=sqlite3.connect(dbpath.resolve().as_uri()+'?mode=ro',uri=True);src.execute('PRAGMA query_only=ON');src.execute('PRAGMA cache_size=-32768')
    try:
        print('Checking duration-relaxed candidates and strict feature deltas...',flush=True)
        result=diagnostics(src,out,json.loads(pre.read_text()))
    finally: src.close()
    if sha(dbpath)!=before or sha(report)!=REPORT_SHA or sha(pre)!=PRE_SHA: raise ValueError('Input changed during audit; do not use this result')
    result.update(status='diagnostic_complete',source_comparison_directory=str(work),source_database_sha256=before,source_report_sha256=REPORT_SHA,preprocessor_sha256=PRE_SHA,
      relaxed_matching_rule='Remove duration only; require 1 original and 1 export across ALL rows sharing the reduced key, and both unmatched under strict matching.',
      limitations=['Relaxed candidates are hypotheses, not verified flow identities.','Raw difference buckets do not prove rounding or an exporter bug.','Representative records are the first 8 per label and cohort, not random samples.','This audit does not inspect packets, reconcile timestamps, or establish full compatibility.'],
      source_modified=False,exporter_modified=False,model_inference_performed=False,preprocessing_refitted=False)
    (out/'diagnostic_report.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    (out/'run_code_hashes.json').write_text(json.dumps({f.name:sha(f) for f in Path(__file__).parent.glob('*.py')},indent=2))
    bundle=out/'v7_tuesday_diagnostic_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for name in ['diagnostic_report.json','representative_records.json','strict_pair_feature_deltas.csv.gz','relaxed_duration_candidates.csv.gz','run_code_hashes.json']: z.write(out/name,name)
    print('TUESDAY DIAGNOSTIC AUDIT COMPLETE');print(json.dumps(result['relaxed_matching'],indent=2));print(f'Upload: {bundle}')

if __name__=='__main__':
    try: main()
    except Exception as exc: print(f'AUDIT STOPPED: {exc}',file=sys.stderr);sys.exit(1)
