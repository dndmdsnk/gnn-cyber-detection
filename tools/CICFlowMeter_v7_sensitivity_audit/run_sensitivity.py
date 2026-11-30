"""Frozen-model matched-cohort 2x2 sensitivity experiment, not an accuracy test."""
import argparse
import csv
import gzip
import hashlib
import json
import shutil
import sqlite3
import sys
import zipfile
from datetime import datetime
from pathlib import Path
import numpy as np
from timing_helpers import EXPORT_DIR, REPORT_SHA, JAR_SHA, sha, times, window, stamp
from check_model_features import transform, EXPECTED_PREPROCESSOR_SHA256

HERE = Path(__file__).resolve().parent
N = 527938
CHECKPOINT_SHA = '7b89605ee514ed1911c6dcd42df7e2340a3e3c167253e839bf817b4d3692cecd'
THRESHOLD = 0.861933171749115
OFFSET_US = 10800 * 1000000
SCENARIOS = {'A': ('wa', 'va'), 'B': ('wb', 'va'), 'C': ('wa', 'vb'), 'D': ('wb', 'vb')}
CONTRASTS = [('A','B'), ('A','C'), ('A','D'), ('C','D'), ('B','D')]
QUERY = '''SELECT a.record,b.record,a.raw,b.raw,a.vec,b.vec FROM groups g
JOIN rows a ON a.sig=g.sig AND a.side='original'
JOIN rows b ON b.sig=g.sig AND b.side='export'
WHERE g.no=1 AND g.ne=1 AND a.eligible=1 AND b.eligible=1'''

def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, allow_nan=False), encoding='utf-8')

def stage_pairs(source, target, config, expected=N):
    target.execute('CREATE TABLE pairs(i INTEGER PRIMARY KEY, original_record INTEGER UNIQUE, export_record INTEGER UNIQUE, src TEXT, dst TEXT, wa INTEGER, wb INTEGER, va BLOB, vb BLOB)')
    batch=[]; moved=0; changed=0; count=0
    for ra, rb, raw_a, raw_b, va, vb in source.execute(QUERY):
        start, duration, bs, be, a, b = times(raw_a, raw_b)
        if not 0 <= bs - OFFSET_US - start < 1000000:
            raise ValueError('Pair violates reviewed Monday offset/residual range')
        if (a['Source IP'], a['Destination IP']) != (b['Src IP'], b['Dst IP']):
            raise ValueError('Directed endpoint mismatch')
        if b['Export Metadata Version'] != 'legacy_candidate_v7':
            raise ValueError('Unexpected metadata profile')
        for blob, row, candidate in [(va,a,False),(vb,b,True)]:
            vector=np.frombuffer(blob,dtype='<f4')
            if vector.shape != (75,) or not np.isfinite(vector).all():
                raise ValueError('Invalid stored feature vector')
            recomputed=np.asarray(transform(row,config,candidate),dtype='<f4')
            if not np.array_equal(vector,recomputed):
                raise ValueError('Stored vector differs from frozen preprocessing')
        wa=window(start+duration); wb=window(be-OFFSET_US)
        moved += wa != wb
        changed += not np.allclose(np.frombuffer(va,dtype='<f4'),np.frombuffer(vb,dtype='<f4'),rtol=1e-6,atol=1e-6)
        batch.append((count,ra,rb,a['Source IP'],a['Destination IP'],wa,wb,va,vb));count+=1
        if len(batch)>=2000:
            target.executemany('INSERT INTO pairs VALUES(?,?,?,?,?,?,?,?,?)',batch);target.commit();batch=[]
        if count%50000==0:print(f'Checked and staged {count:,} pairs...',flush=True)
    if batch:target.executemany('INSERT INTO pairs VALUES(?,?,?,?,?,?,?,?,?)',batch);target.commit()
    if count != expected:raise ValueError(f'Expected {expected} pairs; found {count}')
    target.execute('CREATE INDEX pairs_wa ON pairs(wa,original_record)')
    target.execute('CREATE INDEX pairs_wb ON pairs(wb,original_record)');target.commit()
    return {'pairs':count,'changed_completion_windows':moved,'feature_mismatch_pairs_at_1e_6':changed}

def score_summary(a,b,threshold=THRESHOLD):
    if a.shape != b.shape or a.size==0 or not np.isfinite(a).all() or not np.isfinite(b).all():
        raise ValueError('Incomplete or invalid score arrays')
    delta=np.asarray(b,dtype=np.float64)-np.asarray(a,dtype=np.float64)
    absolute=np.abs(delta);fa=a>=threshold;fb=b>=threshold
    return {'flows':int(a.size),'mean_signed_score_change':float(delta.mean()),
        'mean_absolute_score_change':float(absolute.mean()),'maximum_absolute_score_change':float(absolute.max()),
        'absolute_score_change_percentiles':{str(p):float(np.percentile(absolute,p)) for p in [50,90,95,99]},
        'scores_differing_above_1e_5':int((absolute>1e-5).sum()),
        'flagged_before':int(fa.sum()),'flagged_after':int(fb.sum()),
        'decision_flips':int((fa!=fb).sum()),'unflagged_to_flagged':int((~fa&fb).sum()),
        'flagged_to_unflagged':int((fa&~fb).sum())}

def graph_difference(old_ips, old_x, old_records, new_ips, new_x, new_records):
    common, oi, ni=np.intersect1d(old_ips,new_ips,return_indices=True)
    delta=np.abs(new_x[ni].astype(np.float64)-old_x[oi].astype(np.float64))
    return {'common_nodes':len(common),'nodes_removed':len(old_ips)-len(common),'nodes_added':len(new_ips)-len(common),
      'common_node_max_absolute_feature_change':float(delta.max()) if delta.size else None,
      'common_nodes_changed_above_1e_6':int(np.any(delta>1e-6,axis=1).sum()) if delta.size else 0,
      'flow_records_removed':len(np.setdiff1d(old_records,new_records)),
      'flow_records_added':len(np.setdiff1d(new_records,old_records))}

def infer_all(stage, out, model, builder, torch, count):
    windows=[r[0] for r in stage.execute('SELECT wa FROM pairs UNION SELECT wb FROM pairs ORDER BY 1')]
    snapshots=out/'graph_snapshots';snapshots.mkdir()
    scores=np.lib.format.open_memmap(out/'scores.npy',mode='w+',dtype='<f8',shape=(4,count));scores[:]=np.nan
    graph_rows=[]; differences=[];repeat_done=False
    # Keep at most one graph in memory; snapshots stay local for node-aligned comparisons.
    for letter in 'ABCD':
        wc,vc=SCENARIOS[letter];si='ABCD'.index(letter)
        for wi,w in enumerate(windows,1):
            rows=stage.execute(f'SELECT i,original_record,src,dst,{vc} FROM pairs WHERE {wc}=? ORDER BY original_record',(w,)).fetchall()
            if rows:
                ids=np.asarray([r[0] for r in rows],dtype=np.int64)
                records=np.asarray([r[1] for r in rows],dtype=np.int64)
                matrix=np.vstack([np.frombuffer(r[4],dtype='<f4') for r in rows])
                graph,ips=builder(matrix,[r[2] for r in rows],[r[3] for r in rows]);del rows,matrix
                x=graph.x.numpy().copy();ips=np.asarray(ips,dtype=str)
                with torch.inference_mode():
                    logits=model(graph.x,graph.edge_index,graph.edge_attr)
                    if tuple(logits.shape)!=(len(ids),2) or not torch.isfinite(logits).all():raise ValueError('Invalid model logits')
                    value=torch.softmax(logits,dim=1)[:,1].double().numpy()
                    if not repeat_done:
                        again=torch.softmax(model(graph.x,graph.edge_index,graph.edge_attr),dim=1)[:,1].double().numpy()
                        if not np.allclose(value,again,rtol=0,atol=1e-7):raise ValueError('Repeated CPU inference differs')
                        repeat_done=True
                if np.isfinite(scores[si,ids]).any():raise ValueError('Flow scored twice')
                scores[si,ids]=value
                graph_rows.append({'scenario':letter,'window':stamp(w),'flows':len(ids),'nodes':len(ips),'flagged':int((value>=THRESHOLD).sum())})
                del graph,logits,value
            else:
                records=np.empty(0,dtype=np.int64);ips=np.empty(0,dtype='U1');x=np.empty((0,152),dtype=np.float32)
                graph_rows.append({'scenario':letter,'window':stamp(w),'flows':0,'nodes':0,'flagged':0})
            np.savez(snapshots/f'{letter}_{w}.npz',ips=ips,x=x,records=records)
            for before,after in CONTRASTS:
                if after==letter:
                    with np.load(snapshots/f'{before}_{w}.npz',allow_pickle=False) as old:
                        differences.append({'comparison':before+'_to_'+after,'window':stamp(w),**graph_difference(old['ips'],old['x'],old['records'],ips,x,records)})
            if wi%10==0 or wi==len(windows):print(f'Scenario {letter}: {wi}/{len(windows)} windows',flush=True)
        scores.flush()
        if not np.isfinite(scores[si]).all():raise ValueError(f'Scenario {letter} missing scores')
    return scores,graph_rows,differences

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    ap.add_argument('--comparison-dir',type=Path)
    ap.add_argument('--threads',type=int,default=2)
    args=ap.parse_args();root=args.project_root.resolve()
    if not 1<=args.threads<=8:raise ValueError('--threads must be 1 to 8')
    if args.comparison_dir:
        audit=args.comparison_dir if args.comparison_dir.is_absolute() else root/args.comparison_dir
    else:
        choices=[p.parent for p in (root/EXPORT_DIR).glob('comparison_*/full_monday_comparison.json') if sha(p)==REPORT_SHA]
        if len(choices)!=1:raise ValueError('Specify --comparison-dir; expected one reviewed V7 comparison')
        audit=choices[0]
    rp=audit/'full_monday_comparison.json'
    if sha(rp)!=REPORT_SHA:raise ValueError('Wrong comparison report')
    reference=json.loads(rp.read_text())
    if reference['candidate_jar_sha256']!=JAR_SHA:raise ValueError('Wrong V7 candidate')
    hashes=json.loads((HERE/'source_hashes.json').read_text())
    for rel,expected in hashes.items():
        if sha(root/rel)!=expected:raise ValueError(f'Source/policy changed: {rel}. Send updated source; do not bypass.')
    pre=root/'artifacts/preprocessing/numeric_preprocessor.json'
    cp=root/'artifacts/training/hybrid_20261023_170426_614753/best.pt'
    originals=root/'data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv'
    exported=root/EXPORT_DIR/'flows/Monday-WorkingHours_compat.pcap_Flow.csv'
    expected_inputs={pre:EXPECTED_PREPROCESSOR_SHA256,cp:CHECKPOINT_SHA,
        originals:reference['original_csv_sha256'],exported:reference['export_csv_sha256']}
    for p,expected in expected_inputs.items():
        print(f'Checking {p.name}...',flush=True)
        if sha(p)!=expected:raise ValueError(f'Input hash mismatch: {p}')
    config=json.loads(pre.read_text())
    policy=json.loads((root/'artifacts/training/hybrid_20261023_170426_614753/decision_threshold.json').read_text())
    if policy['threshold']!=THRESHOLD or policy['checkpoint_sha256']!=CHECKPOINT_SHA or policy['checkpoint_epoch']!=4 or policy['preprocessor_sha256']!=EXPECTED_PREPROCESSOR_SHA256:
        raise ValueError('Unexpected frozen policy')
    sys.path.insert(0,str(root/'scripts'))
    import torch
    import torch_geometric
    from hybrid_gnn import HybridEdgeGNN
    from inference_graph import build_inference_graph
    torch.set_num_threads(args.threads);torch.manual_seed(0);torch.use_deterministic_algorithms(True)
    checkpoint=torch.load(cp,map_location='cpu',weights_only=True)
    if checkpoint['epoch']!=4 or checkpoint.get('model_type','hybrid_gnn')!='hybrid_gnn':raise ValueError('Unexpected checkpoint')
    model=HybridEdgeGNN(**checkpoint['model_config'])
    model.load_state_dict(checkpoint['model_state_dict'],strict=True);model.eval()
    for p in model.parameters():p.requires_grad_(False)
    if shutil.disk_usage(audit).free < 3*1024**3:raise ValueError('At least 3 GiB free disk space required')
    database=audit/'comparison.sqlite';before=database.stat()
    guards={p:(p.stat().st_size,p.stat().st_mtime_ns) for p in [*expected_inputs,*[root/r for r in hashes],database]}
    print('Fingerprinting read-only comparison database...',flush=True)
    dbsha=sha(database)
    source=sqlite3.connect(database.resolve().as_uri()+'?mode=ro',uri=True)
    source.execute('PRAGMA query_only=ON');source.execute('PRAGMA cache_size=-32768');source.execute('PRAGMA temp_store=FILE');source.execute('BEGIN')
    out=audit/('sensitivity_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    stage=sqlite3.connect(out/'matched_cohort.sqlite');stage.execute('PRAGMA cache_size=-32768');stage.execute('PRAGMA temp_store=FILE')
    print(f'Audit folder: {out}',flush=True)
    try:
        counts=stage_pairs(source,stage,config)
    finally:source.close()
    if counts['changed_completion_windows']!=256 or counts['feature_mismatch_pairs_at_1e_6']!=407:
        raise ValueError('Counts disagree with reviewed timing/feature reports')
    scores,graphs,differences=infer_all(stage,out,model,build_inference_graph,torch,N)
    contrasts={a+'_to_'+b:score_summary(scores['ABCD'.index(a)],scores['ABCD'.index(b)]) for a,b in CONTRASTS}
    # Changes can propagate to unmoved flows through altered node/graph context.
    masks=np.zeros((2,N),dtype=bool)
    for i,wa,wb,va,vb in stage.execute('SELECT i,wa,wb,va,vb FROM pairs'):
        masks[0,i]=wa!=wb;masks[1,i]=not np.allclose(np.frombuffer(va,dtype='<f4'),np.frombuffer(vb,dtype='<f4'),rtol=1e-6,atol=1e-6)
    subgroup={}
    for name,mask in [('timing_moved',masks[0]),('timing_unchanged',~masks[0]),('features_mismatched',masks[1]),('features_matched',~masks[1])]:
        subgroup[name]={a+'_to_'+b:score_summary(scores['ABCD'.index(a),mask],scores['ABCD'.index(b),mask]) for a,b in CONTRASTS} if mask.any() else {}
    with gzip.open(out/'paired_scores.csv.gz','wt',encoding='utf-8',newline='') as h:
        writer=csv.writer(h);writer.writerow(['original_record','export_record','original_window','precise_window_scenario','score_A','score_B','score_C','score_D'])
        for i,ra,rb,wa,wb in stage.execute('SELECT i,original_record,export_record,wa,wb FROM pairs ORDER BY original_record'):
            writer.writerow([ra,rb,stamp(wa),stamp(wb),*[float(scores[j,i]) for j in range(4)]])
    stage.close();scores.flush()
    for p,old in guards.items():
        if (p.stat().st_size,p.stat().st_mtime_ns)!=old:raise ValueError(f'Input changed during audit: {p}')
    for p,expected in {**expected_inputs,**{root/r:v for r,v in hashes.items()}}.items():
        if sha(p)!=expected:raise ValueError(f'Input content changed: {p}')
    report={'status':'matched_cohort_sensitivity_complete','scope':'Monday 527938 valid uniquely aligned pairs, SAME restricted cohort in all four scenarios; not original complete graphs.',
      'excluded_per_input':{'ambiguous':1963,'unmatched':2,'invalid_duration':15},'counts':counts,
      'scenarios':{'A':'Original features + original completion windows','B':'Original features + precise completion under 10800-second diagnostic offset','C':'V7 features + original completion windows','D':'V7 features + precise completion under diagnostic offset'},
      'comparison_interpretation':{'A_to_B':'Timing effect with original features','A_to_C':'Feature effect with original timing','A_to_D':'Combined effect','C_to_D':'Timing effect with V7 features','B_to_D':'Feature effect with precise timing'},
      'contrasts':contrasts,'subgroups':subgroup,'threshold':THRESHOLD,'checkpoint_sha256':CHECKPOINT_SHA,
      'preprocessor_sha256':EXPECTED_PREPROCESSOR_SHA256,'candidate_jar_sha256':JAR_SHA,'comparison_report_sha256':REPORT_SHA,
      'comparison_database_sha256':dbsha,'source_and_policy_hashes':hashes,'input_csv_hashes':{'original':reference['original_csv_sha256'],'export':reference['export_csv_sha256']},
      'runtime':{'python':sys.version,'torch':torch.__version__,'torch_geometric':torch_geometric.__version__,'numpy':np.__version__,'device':'cpu','threads':args.threads},
      'limitations':['Restricted-cohort graphs differ from full Monday baseline graphs.','Monday is training-day benign traffic; this is NOT held-out accuracy or live detection evidence.','Offset is a diagnostic alignment scenario, not a timezone rule.','Last-seen is not exporter availability; buffering and timeout delays are not simulated.','No labels used; no refitting, optimizer updates, threshold tuning or original input changes.'],
      'preprocessing_refitted':False,'optimizer_updates':0,'ground_truth_used':False,'input_files_modified':False}
    write_json(out/'sensitivity_report.json',report);write_json(out/'window_graph_statistics.json',graphs);write_json(out/'window_graph_differences.json',differences)
    write_json(out/'run_code_hashes.json',{p.name:sha(p) for p in HERE.glob('*.py')})
    bundle=out/'v7_sensitivity_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for name in ['sensitivity_report.json','window_graph_statistics.json','window_graph_differences.json','paired_scores.csv.gz','run_code_hashes.json']:z.write(out/name,name)
    print('\nMATCHED-COHORT SENSITIVITY AUDIT COMPLETE')
    print(json.dumps(contrasts,indent=2))
    print(f'Upload: {bundle}')
    print('Keep matched_cohort.sqlite, scores.npy and graph_snapshots locally.')

if __name__=='__main__':
    try:main()
    except Exception as exc:
        print(f'\nSENSITIVITY AUDIT STOPPED: {exc}',file=sys.stderr)
        sys.exit(1)
