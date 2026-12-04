"""Check reduced graph projection and untrained model before a separate training run."""
import json
from pathlib import Path
import numpy as np
import torch
from torch_geometric.data import Data
from hybrid_gnn import HybridEdgeGNN
from reduced_features import load_schema,reduce_graph,SCHEMA,SCHEMA_SHA
ROOT=Path(__file__).resolve().parents[2]

def main():
    load_schema(ROOT)
    folder=ROOT/'data/graphs/cicids2017'
    manifest=json.loads((folder/'graph_manifest.json').read_text())
    if manifest['preprocessor_sha256']!=SCHEMA['parent_preprocessor_sha256']:raise ValueError('Manifest fingerprint mismatch')
    entry=next(e for e in manifest['graphs'] if e['split']=='train' and e['attack_edges']>0)
    payload=torch.load(folder/entry['file'],map_location='cpu',weights_only=True)
    original=Data.from_dict(payload['graph'])
    reduced=reduce_graph(original,payload['metadata'])
    assert reduced.x.shape==(original.num_nodes,106)
    assert reduced.edge_attr.shape==(original.num_edges,52)
    assert torch.equal(reduced.edge_index,original.edge_index)
    assert torch.equal(reduced.edge_y,original.edge_y)
    changed=original.clone()
    removed=sorted(set(range(75))-set(SCHEMA['retained_indices']))
    changed.edge_attr[:,removed]+=1000
    changed.x.fill_(-12345)
    projected=reduce_graph(changed,payload['metadata'])
    assert torch.equal(reduced.x,projected.x) and torch.equal(reduced.edge_attr,projected.edge_attr)
    torch.manual_seed(42)
    model=HybridEdgeGNN(node_features=106,edge_features=52)
    model.eval()
    logits=model(reduced.x,reduced.edge_index,reduced.edge_attr)
    assert logits.shape==(original.num_edges,2) and torch.isfinite(logits).all()
    loss=torch.nn.functional.cross_entropy(logits,reduced.edge_y)
    loss.backward()
    for branch in (model.gcn,model.sage,model.gat):
        grads=[p.grad for p in branch.parameters() if p.requires_grad]
        assert all(g is not None and torch.isfinite(g).all() for g in grads)
        assert any(torch.count_nonzero(g)>0 for g in grads)
    report={'status':'reduced_graph_and_model_checks_passed','feature_schema_sha256':SCHEMA_SHA,
        'training_graph':entry['file'],'edge_features':52,'node_features':106,
        'edges':int(original.num_edges),'removed_feature_isolation_passed':True,
        'all_three_branch_gradients_checked':True,'optimizer_updates':0,
        'test_split_opened':False,'full_exporter_compatibility_established':False}
    out=ROOT/'artifacts/exporter_audit'/('reduced_preflight_'+__import__('datetime').datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    out.mkdir(parents=True,exist_ok=False)
    path=out/'reduced_preflight_report.json';path.write_text(json.dumps(report,indent=2),encoding='utf-8')
    print(json.dumps(report,indent=2));print('Report:',path)
if __name__=='__main__':main()
