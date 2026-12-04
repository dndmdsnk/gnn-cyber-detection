"""Frozen test evaluation for reduced-feature Hybrid GNN v1."""
import argparse,hashlib,json,sys,zipfile
from pathlib import Path
from datetime import datetime
import numpy as np

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def verify_schema(run, config, schema, schema_sha):
    # Training stores the source-file hash in config, but reserializes its
    # run-local JSON copy. Compare that copy by content, preserving list order.
    if config.get('feature_schema_sha256') != schema_sha:
        raise ValueError('Source feature schema fingerprint differs from training configuration')
    saved = json.loads((run/'feature_schema.json').read_text(encoding='utf-8-sig'))
    if saved != schema:
        raise ValueError('Run feature schema content differs from installed feature schema')

def metrics(y,s,labels,threshold):
    p=s>=threshold
    tp=int(np.sum(p&(y==1)));fp=int(np.sum(p&(y==0)))
    fn=int(np.sum(~p&(y==1)));tn=int(np.sum(~p&(y==0)))
    detail={}
    for label in sorted(set(labels.tolist())):
        mask=labels==label;n=int(mask.sum());flagged=int(p[mask].sum())
        detail[label]={'rows':n,'flagged_as_attack':flagged,'not_flagged':n-flagged,
                       'false_positive_rate' if label=='BENIGN' else 'recall':flagged/n}
    return {'threshold':float(threshold),'precision':tp/(tp+fp) if tp+fp else 0.,
      'recall':tp/(tp+fn),'f1':2*tp/(2*tp+fp+fn),'false_positive_rate':fp/(fp+tn),
      'predicted_attack_flows':tp+fp,'confusion_matrix':[[tn,fp],[fn,tp]],
      'confusion_matrix_layout':'[[TN, FP], [FN, TP]]','per_original_label':detail}

def main():
    import torch
    from torch_geometric.data import Data
    from sklearn.metrics import average_precision_score,roc_auc_score
    from hybrid_gnn import HybridEdgeGNN
    from reduced_features import SCHEMA,SCHEMA_SHA,load_schema,reduce_graph
    root=Path(__file__).resolve().parents[2]
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run-dir',type=Path)
    p.add_argument('--policy',type=Path,help='Optional explicit frozen decision_policy.json')
    p.add_argument('--device',choices=['auto','cpu','cuda'],default='auto')
    args=p.parse_args();load_schema(root)
    run=args.run_dir
    if run is None:
        candidates=[]
        for directory in (root/'artifacts/training').glob('hybrid_reduced_*'):
            path=directory/'config.json'
            if path.is_file() and (directory/'best.pt').is_file():
                config=json.loads(path.read_text(encoding='utf-8-sig'))
                if config.get('feature_schema_sha256')==SCHEMA_SHA:candidates.append(directory)
        if len(candidates)!=1:
            raise ValueError('Specify --run-dir: expected exactly one matching run; found '+str([str(x) for x in candidates]))
        run=candidates[0]
    elif not run.is_absolute():run=root/run
    config=json.loads((run/'config.json').read_text(encoding='utf-8-sig'))
    verify_schema(run, config, SCHEMA, SCHEMA_SHA)
    for name,expected in config['source_sha256'].items():
        if sha(Path(__file__).parent/name)!=expected:raise ValueError('Training source changed: '+name)
    manifest_path=root/'data/graphs/cicids2017/graph_manifest.json'
    if sha(manifest_path)!=config['graph_manifest_sha256']:raise ValueError('Graph manifest changed')
    manifest=json.loads(manifest_path.read_text())
    if manifest['preprocessor_sha256']!=SCHEMA['parent_preprocessor_sha256']:raise ValueError('Manifest preprocessor differs')
    history=json.loads((run/'history.json').read_text())
    expected_epoch=max(history,key=lambda x:x['validation']['average_precision'])['epoch']
    checkpoint_path=run/'best.pt';checkpoint_hash=sha(checkpoint_path)
    expected_checkpoint='d2d91025ddb0e31cac034730c2aa638d4c95321e39bb003dbba34dfb42e2a8a4'
    expected_policy='270b2483e8280b118a897df1155fba85e98b9e44be29f84c027fba58c306c575'
    if checkpoint_hash!=expected_checkpoint or expected_epoch!=7:
        raise ValueError('Checkpoint does not match the reviewed epoch 7 threshold report')
    policy_path=args.policy
    if policy_path is not None:
        if not policy_path.is_absolute():policy_path=root/policy_path
    else:
        matches=[q for q in run.glob('threshold_validation_*/decision_policy.json') if sha(q)==expected_policy]
        if not matches:raise ValueError('Reviewed policy not found; specify --policy with its path')
        policy_path=sorted(matches)[0]  # All matches have identical reviewed bytes.
    policy_bytes=policy_path.read_bytes()
    if hashlib.sha256(policy_bytes).hexdigest()!=expected_policy:
        raise ValueError('Decision policy differs from the reviewed validation policy')
    policy=json.loads(policy_bytes)
    if (policy['checkpoint_sha256']!=checkpoint_hash or policy['feature_schema_sha256']!=SCHEMA_SHA
        or policy['parent_preprocessor_sha256']!=SCHEMA['parent_preprocessor_sha256']
        or policy['selection_split']!='validation' or policy['comparison']!='>='):
        raise ValueError('Policy provenance differs')
    threshold=float(policy['threshold'])
    if not np.isfinite(threshold) or not 0<=threshold<=1:raise ValueError('Invalid threshold')
    checkpoint=torch.load(checkpoint_path,map_location='cpu',weights_only=True)
    if checkpoint['epoch']!=expected_epoch:raise ValueError('best.pt does not match validation-AP selection')
    if checkpoint['configuration']!=config or checkpoint['model_config']!=config['model']:raise ValueError('Checkpoint configuration differs')
    if args.device=='cuda' and not torch.cuda.is_available():raise ValueError('CUDA unavailable')
    device=torch.device('cuda' if args.device!='cpu' and torch.cuda.is_available() else 'cpu')
    model=HybridEdgeGNN(**checkpoint['model_config']).to(device)
    model.load_state_dict(checkpoint['model_state_dict'],strict=True);model.eval()
    entries=sorted([e for e in manifest['graphs'] if e['split']=='test'],key=lambda e:e['window_start'])
    if len(entries)!=97:raise ValueError('Expected 97 test graphs')
    ys=[];ss=[];ls=[];files=[];positions=[]
    print('Run:',run);print('Device:',device);print('Checkpoint epoch:',expected_epoch,flush=True);print('Frozen threshold:',threshold,flush=True)
    with torch.inference_mode():
        for i,entry in enumerate(entries,1):
            path=(manifest_path.parent/entry['file']).resolve()
            if not path.is_relative_to(manifest_path.parent.resolve()):raise ValueError('Invalid graph path')
            payload=torch.load(path,map_location='cpu',weights_only=True);meta=payload['metadata']
            if meta['split']!='test':raise ValueError('Non-test graph')
            graph=reduce_graph(Data.from_dict(payload['graph']),meta)
            y=graph.edge_y.numpy();labels=np.asarray(meta['original_labels'],dtype=str)
            if len(y)!=entry['edges'] or int(y.sum())!=entry['attack_edges']:raise ValueError('Graph counts differ')
            if labels.shape!=y.shape or not np.array_equal((labels!='BENIGN').astype(int),y):raise ValueError('Original labels disagree')
            graph=graph.to(device)
            logits=model(graph.x,graph.edge_index,graph.edge_attr)
            if not torch.isfinite(logits).all():raise ValueError('Nonfinite model output')
            scores=torch.softmax(logits,dim=1)[:,1].cpu().numpy()
            ys.append(y);ss.append(scores);ls.append(labels)
            files.extend([entry['file']]*len(y));positions.append(np.arange(len(y),dtype=np.int64))
            if i%10==0 or i==len(entries):print(f'Test graphs: {i}/{len(entries)}',flush=True)
    y=np.concatenate(ys);s=np.concatenate(ss).astype(np.float64);labels=np.concatenate(ls)
    if len(y)!=703198 or int(y.sum())!=288923:raise ValueError('Test totals differ')
    report={'model_type':'hybrid_gnn_reduced','checkpoint_epoch':expected_epoch,'checkpoint_sha256':checkpoint_hash,
        'feature_schema_sha256':SCHEMA_SHA,'evaluation_split':'test','threshold_selection_split':'validation',
        'rows':len(y),'attack_rows':int(y.sum()),'graphs':len(entries),
        'average_precision':float(average_precision_score(y,s)),
        'roc_auc':float(roc_auc_score(y,s)),
        'selected':metrics(y,s,labels,threshold),
        'decision_policy_sha256':expected_policy,'graph_manifest_sha256':config['graph_manifest_sha256'],
        'device':str(device),'threshold_tuned_on_test':False,'optimizer_updates':0,
        'preprocessing_refitted':False,'full_exporter_compatibility_established':False,
        'live_deployment_validated':False,
        'evaluation_note':'Friday split previously used for the original baseline; this is a model comparison on that same split.',
        'score_file':'test_scores.npz'}
    if sha(checkpoint_path)!=checkpoint_hash or sha(policy_path)!=expected_policy:
        raise ValueError('Checkpoint or policy changed during evaluation')
    out=run/('test_frozen_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    (out/'decision_policy.json').write_bytes(policy_bytes)
    np.savez_compressed(out/'test_scores.npz',y=y,scores=s,original_labels=labels,
        graph_files=np.asarray(files,dtype=str),edge_positions=np.concatenate(positions),
        threshold=np.asarray(threshold),checkpoint_sha256=np.asarray(checkpoint_hash),
        decision_policy_sha256=np.asarray(expected_policy))
    report['test_scores_sha256']=sha(out/'test_scores.npz')
    report['evaluation_script_sha256']=sha(Path(__file__))
    (out/'test_report.json').write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf-8')
    with zipfile.ZipFile(out/'reduced_test_results.zip','x',zipfile.ZIP_DEFLATED) as z:
        for name in ('test_report.json','decision_policy.json'):z.write(out/name,name)
    print('FROZEN REDUCED MODEL TEST EVALUATION COMPLETE')
    print(json.dumps(report,indent=2));print('Upload:',out/'reduced_test_results.zip')
    print('Scores retained locally:',out/'test_scores.npz')
if __name__=='__main__':
    try:main()
    except Exception as exc:print('TEST EVALUATION STOPPED:',exc,file=sys.stderr);sys.exit(1)
