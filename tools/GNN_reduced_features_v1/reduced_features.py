import hashlib,json
from pathlib import Path
import numpy as np
HERE=Path(__file__).resolve().parent
SCHEMA_BYTES=(HERE/'feature_schema.json').read_bytes()
SCHEMA=json.loads(SCHEMA_BYTES)
SCHEMA_SHA=hashlib.sha256(SCHEMA_BYTES).hexdigest()

def load_schema(root):
    raw=(root/'artifacts/preprocessing/numeric_preprocessor.json').read_bytes()
    if hashlib.sha256(raw).hexdigest()!=SCHEMA['parent_preprocessor_sha256']:
        raise ValueError('Parent preprocessing fingerprint differs')
    if json.loads(raw)['output_features']!=SCHEMA['parent_output_features']:
        raise ValueError('Parent feature order differs')
    return SCHEMA

def project_arrays(edge_attr,edge_index,node_count):
    if edge_attr.ndim!=2 or edge_attr.shape[1]!=75:raise ValueError('Expected 75 original edge features')
    if edge_index.shape!=(2,len(edge_attr)):raise ValueError('Invalid connectivity')
    if not np.isfinite(edge_attr).all():raise ValueError('Nonfinite original features')
    if edge_index.size and (edge_index.min()<0 or edge_index.max()>=node_count):raise ValueError('Invalid node index')
    selected=np.ascontiguousarray(edge_attr[:,SCHEMA['retained_indices']],dtype=np.float32)
    src,dst=edge_index
    outgoing=np.bincount(src,minlength=node_count).astype(np.float64)
    incoming=np.bincount(dst,minlength=node_count).astype(np.float64)
    sums_out=np.zeros((node_count,selected.shape[1]),dtype=np.float64)
    sums_in=np.zeros_like(sums_out)
    np.add.at(sums_out,src,selected);np.add.at(sums_in,dst,selected)
    nodes=np.ascontiguousarray(np.column_stack([np.log1p(outgoing),np.log1p(incoming),
        sums_out/np.maximum(outgoing[:,None],1),sums_in/np.maximum(incoming[:,None],1)]),dtype=np.float32)
    return selected,nodes

def reduce_graph(graph,metadata):
    import torch
    if metadata.get('edge_feature_names')!=SCHEMA['parent_output_features']:
        raise ValueError('Graph feature names/order missing or different')
    if metadata.get('preprocessor_sha256')!=SCHEMA['parent_preprocessor_sha256']:
        raise ValueError('Graph preprocessor mismatch')
    edge,nodes=project_arrays(graph.edge_attr.cpu().numpy(),graph.edge_index.cpu().numpy(),int(graph.num_nodes))
    # Rebuild node means from retained features; never reuse the 152-column x.
    result=graph.clone()
    result.edge_attr=torch.from_numpy(edge);result.x=torch.from_numpy(nodes)
    return result
