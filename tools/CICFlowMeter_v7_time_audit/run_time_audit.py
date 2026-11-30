"""Read-only Monday timing alignment diagnostic; no timezone assignment or graph creation."""
import argparse,collections,hashlib,json,sqlite3,sys,zipfile
from datetime import datetime,timedelta
from pathlib import Path
HERE=Path(__file__).resolve().parent
EXPORT_DIR='artifacts/exporter_audit/v7_full_monday_20261129_202338_536668'
REPORT_SHA='9f4f115056a830c7e87752cdb53cb06fe30cd447207a69b9e0caa744958d6eb7'
JAR_SHA='5fdd58df87bee51f7140b5f2cde668a488eaf2dd7536ecf5b27f70b983d04cfb'
EPOCH=datetime(1970,1,1)
QUERY="""SELECT a.record,b.record,a.raw,b.raw FROM groups g
 JOIN rows a ON a.sig=g.sig AND a.side='original'
 JOIN rows b ON b.sig=g.sig AND b.side='export'
 WHERE g.no=1 AND g.ne=1 AND a.eligible=1 AND b.eligible=1"""

def sha(path):
    with path.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()

def original_us(value):
    # Existing dataset interpretation only; never apply this to PCAP epochs.
    dt=datetime.strptime(value.strip(),'%d/%m/%Y %H:%M:%S')
    if 1<=dt.hour<=5:dt+=timedelta(hours=12)
    elif not 8<=dt.hour<=12:raise ValueError(f'Unexpected Monday original hour: {value}')
    if dt.date().isoformat()!='2017-07-03':raise ValueError('Unexpected original date')
    d=dt-EPOCH
    return (d.days*86400+d.seconds)*1000000+d.microseconds

def stamp(us):return (EPOCH+timedelta(microseconds=us)).isoformat(sep=' ')
def window(us):return us//300000000*300000000

def times(rawa,rawb):
    a,b=json.loads(rawa),json.loads(rawb)
    start=original_us(a['Timestamp']);duration=int(a['Flow Duration'])
    bs=int(b['Export Flow Start Unix Us']);be=int(b['Export Flow Last Seen Unix Us'])
    if duration<0 or be-bs!=duration:raise ValueError('Duration or metadata inconsistency in matched pair')
    return start,duration,bs,be,a,b

def analyze(db,expected):
    offsets=collections.Counter();n=0
    for _,_,a,b in db.execute(QUERY):
        start,duration,bs,be,_,_=times(a,b)
        offsets[(bs-start)//1000000]+=1;n+=1
        if n%100000==0:print(f'Offset inventory: {n:,} pairs...',flush=True)
    if n!=expected or n==0:raise ValueError(f'Expected {expected} valid pairs, found {n}')
    # A diagnostic scenario inferred from matched records, not a timezone claim.
    peak=max(offsets.values());modes=sorted(k for k,v in offsets.items() if v==peak)
    result={'valid_unique_pairs':n,'observed_whole_second_offsets':[{'seconds':k,'pairs':v} for k,v in offsets.most_common(20)],
            'distinct_whole_second_offsets':len(offsets),'modal_offset_candidates_seconds':modes,
            'modal_offset_support_pairs':peak,'modal_offset_support_fraction':peak/n}
    if len(modes)!=1:
        result['scenario_status']='not_evaluated_tied_modal_offsets';return result,[]
    offset=modes[0]*1000000;counts=collections.Counter();examples=[];windows=collections.defaultdict(collections.Counter);resmin=resmax=None
    for nr,nc,a,b in db.execute(QUERY):
        start,duration,bs,be,original,exported=times(a,b)
        aligned_start=bs-offset;aligned_end=be-offset;residual=aligned_start-start
        resmin=residual if resmin is None else min(resmin,residual);resmax=residual if resmax is None else max(resmax,residual)
        start_match=window(start)==window(aligned_start)
        end_match=window(start+duration)==window(aligned_end)
        interval=0<=residual<1000000
        # Scenario if original recorded second were truncated (not established).
        lower=window(start+duration);upper=window(start+duration+999999)
        possible=lower<=window(aligned_end)<=upper
        counts['start_window_matches' if start_match else 'start_window_differences']+=1
        counts['completion_window_matches' if end_match else 'completion_window_differences']+=1
        counts['within_original_second_truncation_scenario' if interval else 'outside_original_second_truncation_scenario']+=1
        if not end_match:counts['completion_difference_within_truncation_scenario' if possible else 'completion_difference_outside_truncation_scenario']+=1
        windows[stamp(lower)]['original_valid_unique_flows']+=1
        windows[stamp(window(aligned_end))]['export_valid_unique_flows_under_offset_scenario']+=1
        if (not end_match or not interval) and len(examples)<40:
            examples.append({'original_record':nr,'export_record':nc,'protocol':original['Protocol'],
              'original_timestamp':original['Timestamp'],'original_interpreted_start':stamp(start),
              'export_start_unix_us':bs,'export_last_seen_unix_us':be,'start_residual_us_after_offset':residual,
              'original_completion_window':stamp(lower),'export_completion_window_under_scenario':stamp(window(aligned_end)),
              'within_second_truncation_scenario':interval,'completion_window_within_truncation_scenario':possible})
    result.update(scenario_status='evaluated_for_diagnostics_only',scenario_offset_seconds=modes[0],
        residual_us_minimum=resmin,residual_us_maximum=resmax,counts=dict(counts),first_40_examples=examples)
    return result,[{'window_start_wall_clock_scenario':k,**v} for k,v in sorted(windows.items())]

def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    ap.add_argument('--comparison-dir',type=Path);args=ap.parse_args();root=args.project_root.resolve()
    if args.comparison_dir:
        audit=args.comparison_dir if args.comparison_dir.is_absolute() else root/args.comparison_dir
    else:
        choices=[p.parent for p in (root/EXPORT_DIR).glob('comparison_*/full_monday_comparison.json') if sha(p)==REPORT_SHA]
        if len(choices)!=1:raise ValueError(f'Found {len(choices)} matching audits; supply --comparison-dir explicitly')
        audit=choices[0]
    reportpath=audit/'full_monday_comparison.json'
    if sha(reportpath)!=REPORT_SHA:raise ValueError('Comparison report differs from reviewed V7 report')
    reference=json.loads(reportpath.read_text());database=audit/'comparison.sqlite';before=database.stat()
    if reference['candidate_jar_sha256']!=JAR_SHA:raise ValueError('Wrong candidate profile')
    for path,expected in [(root/'data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv',reference['original_csv_sha256']),
                           (root/EXPORT_DIR/'flows/Monday-WorkingHours_compat.pcap_Flow.csv',reference['export_csv_sha256'])]:
        print(f'Checking {path.name}...',flush=True)
        if sha(path)!=expected:raise ValueError('Source CSV hash differs')
    db=sqlite3.connect(database.resolve().as_uri()+'?mode=ro',uri=True)
    db.execute('PRAGMA query_only=ON');db.execute('PRAGMA cache_size=-32768');db.execute('PRAGMA temp_store=FILE')
    try:
        result,windows=analyze(db,527938)
    finally:db.close()
    after=database.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('Audit database changed during inspection')
    result.update(status='timing_diagnostic_complete',candidate_jar_sha256=JAR_SHA,source_comparison_sha256=REPORT_SHA,
      scope='527938 valid uniquely aligned Monday pairs only; excludes 1963 ambiguous rows, 2 unmatched rows and 15 invalid-duration rows per input.',
      original_timestamp_rule='Day-first, second-resolution. Existing dataset-specific rule: add 12 hours for 01-05, preserve 08-12. No timezone assigned.',
      offset_definition='floor((export epoch microseconds - interpreted original naive wall-clock microseconds since 1970)/1e6).',
      uncertainty_assumption='The [recorded second, recorded second+1 second) interval is a truncation scenario only. Timestamp rounding semantics are not established.',
      limitations=['Modal offset is inferred alignment evidence, not an authoritative timezone or conversion policy.',
      'Only aligned pairs are counted; these are not complete graph-window inventories.',
      'Last-seen time is not actual exporter emission time; timeout and buffering delays are not modeled.',
      'No automatic timestamp correction, row filtering, graph construction, model inference or refitting.'],
      input_files_modified=False,timezone_assigned=False,full_temporal_compatibility_established=False)
    out=audit/('time_audit_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    (out/'timing_report.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
    (out/'matched_window_counts.json').write_text(json.dumps(windows,indent=2),encoding='utf-8')
    bundle=out/'v7_timing_audit_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for p in [out/'timing_report.json',out/'matched_window_counts.json']:z.write(p,p.name)
    print('\nTIMING DIAGNOSTIC COMPLETE')
    print(json.dumps({k:result[k] for k in ['valid_unique_pairs','observed_whole_second_offsets','scenario_status']},indent=2))
    print(f'Upload: {bundle}')

if __name__=='__main__':
    try:main()
    except Exception as e:print(f'\nTIME AUDIT STOPPED: {e}',file=sys.stderr);sys.exit(1)
