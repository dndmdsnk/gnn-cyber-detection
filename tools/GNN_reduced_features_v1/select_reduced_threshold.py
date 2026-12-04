"""Validation-only threshold selection for reduced-feature Hybrid GNN v1."""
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

def choose_threshold(y,scores):
    y=np.asarray(y);scores=np.asarray(scores,dtype=np.float64)
    if y.ndim!=1 or scores.shape!=y.shape or not len(y):raise ValueError('Invalid score shapes')
    if not np.isin(y,[0,1]).all() or not np.isfinite(scores).all() or ((scores<0)|(scores>1)).any():raise ValueError('Invalid labels/scores')
    positives=int(y.sum())
    if positives==0 or positives==len(y):raise ValueError('Both classes required')
    order=np.argsort(-scores,kind='stable');s=scores[order];truth=y[order]
    ends=np.r_[np.flatnonzero(s[:-1]!=s[1:]),len(s)-1]
    tp=np.cumsum(truth,dtype=np.int64)
    best_num,best_den,threshold=0,1,float(s[0])
    # Descending unique thresholds: keep first on exactly equal rational F1.
    for end in ends:
        num=2*int(tp[end]);den=int(end)+1+positives
        if num*best_den>best_num*den:
            best_num,best_den,threshold=num,den,float(s[end])
    return threshold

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
    checkpoint=torch.load(checkpoint_path,map_location='cpu',weights_only=True)
    if checkpoint['epoch']!=expected_epoch:raise ValueError('best.pt does not match validation-AP selection')
    if checkpoint['configuration']!=config or checkpoint['model_config']!=config['model']:raise ValueError('Checkpoint configuration differs')
    if args.device=='cuda' and not torch.cuda.is_available():raise ValueError('CUDA unavailable')
    device=torch.device('cuda' if args.device!='cpu' and torch.cuda.is_available() else 'cpu')
    model=HybridEdgeGNN(**checkpoint['model_config']).to(device)
    model.load_state_dict(checkpoint['model_state_dict'],strict=True);model.eval()
    entries=sorted([e for e in manifest['graphs'] if e['split']=='validation'],key=lambda e:e['window_start'])
    if len(entries)!=98:raise ValueError('Expected 98 validation graphs')
    ys=[];ss=[];ls=[];files=[];positions=[]
    print('Run:',run);print('Device:',device);print('Checkpoint epoch:',expected_epoch,flush=True)
    with torch.inference_mode():
        for i,entry in enumerate(entries,1):
            path=(manifest_path.parent/entry['file']).resolve()
            if not path.is_relative_to(manifest_path.parent.resolve()):raise ValueError('Invalid graph path')
            payload=torch.load(path,map_location='cpu',weights_only=True);meta=payload['metadata']
            if meta['split']!='validation':raise ValueError('Non-validation graph')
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
            if i%10==0 or i==len(entries):print(f'Validation graphs: {i}/{len(entries)}',flush=True)
    y=np.concatenate(ys);s=np.concatenate(ss).astype(np.float64);labels=np.concatenate(ls)
    if len(y)!=458953 or int(y.sum())!=2216:raise ValueError('Validation totals differ')
    threshold=choose_threshold(y,s)
    report={'model_type':'hybrid_gnn_reduced','checkpoint_epoch':expected_epoch,'checkpoint_sha256':checkpoint_hash,
       'feature_schema_sha256':SCHEMA_SHA,'selection_split':'validation','rows':len(y),'attack_rows':int(y.sum()),
       'average_precision':float(average_precision_score(y,s)),'roc_auc':float(roc_auc_score(y,s)),
       'selection_rule':'Maximum validation binary F1; highest observed threshold on exact rational F1 ties; ATTACK when score >= threshold.',
       'baseline_0_5':metrics(y,s,labels,0.5),'selected':metrics(y,s,labels,threshold),
       'test_split_evaluated':False,'optimizer_updates':0,'full_exporter_compatibility_established':False}
    if sha(checkpoint_path)!=checkpoint_hash:raise ValueError('Checkpoint changed during selection')
    out=run/('threshold_validation_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
    policy={'model_type':'hybrid_gnn_reduced','checkpoint_sha256':checkpoint_hash,'feature_schema_sha256':SCHEMA_SHA,
        'parent_preprocessor_sha256':SCHEMA['parent_preprocessor_sha256'],'threshold':threshold,'comparison':'>=',
        'selection_split':'validation','live_deployment_validated':False}
    (out/'decision_policy.json').write_text(json.dumps(policy,indent=2),encoding='utf-8')
    report['decision_policy_sha256']=sha(out/'decision_policy.json')
    (out/'threshold_report.json').write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf-8')
    np.savez_compressed(out/'validation_scores.npz',y=y,scores=s,original_labels=labels,
                        graph_files=np.asarray(files,dtype=str),edge_positions=np.concatenate(positions))
    with zipfile.ZipFile(out/'reduced_threshold_results.zip','x',zipfile.ZIP_DEFLATED) as z:
        for name in ('threshold_report.json','decision_policy.json'):z.write(out/name,name)
    print(json.dumps(report,indent=2));print('Upload:',out/'reduced_threshold_results.zip')
if __name__=='__main__':
    try:main()
    except Exception as exc:print('THRESHOLD SELECTION STOPPED:',exc,file=sys.stderr);sys.exit(1)
