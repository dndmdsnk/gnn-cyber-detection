import sys,tempfile,sqlite3,json,struct,gzip,csv
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
import run_diagnostics as d
with tempfile.TemporaryDirectory() as tmp:
    db=sqlite3.connect(':memory:');db.execute('CREATE TABLE rows(side,record,sig,eligible,protocol,raw,vec)')
    def add(side,record,port,duration,feature=0):
        sig=json.dumps([6,'a',port,'b',80,duration,2,2,20,20])
        raw=json.dumps({'Label':'SSH-Patator','Flow Duration':str(duration),'Flow IAT Max':str(feature)})
        db.execute('INSERT INTO rows VALUES(?,?,?,?,?,?,?)',(side,record,sig,1,'6',raw,struct.pack('<75f',feature,*([0]*74))))
    # strict unique mismatch, relaxed unique, ambiguous relaxed, no counterpart
    for side in ['original','export']:
        add(side,1,1,10,0 if side=='original' else 1)
        add(side,2,2,10 if side=='original' else 11)
    add('original',3,3,10);add('original',4,3,11);add('export',3,3,12)
    add('original',5,4,10)
    db.execute("CREATE TABLE groups AS SELECT sig,SUM(side='original') no,SUM(side='export') ne FROM rows GROUP BY sig")
    result=d.diagnostics(db,Path(tmp),{'output_features':['Flow IAT Max']+['unused'+str(i) for i in range(74)]},{'original':5,'export':3},{'valid_unique_pairs':1,'pairs_with_model_feature_mismatches':1})
    assert result['relaxed_matching']['exploratory_one_to_one_candidates']==1
    assert result['relaxed_matching']['original_unmatched_in_ambiguous_relaxed_groups']==2
    assert result['relaxed_matching']['original_unmatched_without_relaxed_counterpart']==1
    assert result['duration_delta_buckets_us']['SSH-Patator']['<=1']==1
    assert result['feature_delta_counts']['Flow IAT Max']['export_above']==1
    assert d.delta('Infinity','0') is None
    assert d.relaxed_key(json.dumps([6,'a',1,'b',80,10,2,2,20,20]))==d.relaxed_key(json.dumps([6,'a',1,'b',80,999,2,2,20,20]))
    with gzip.open(Path(tmp)/'relaxed_duration_candidates.csv.gz','rt') as f:
        rows=list(csv.DictReader(f));assert len(rows)==1 and rows[0]['identity_validated']=='False'
print('PASS: strict delta, relaxed unique, ambiguity exclusion, unmatched coverage, Decimal delta and output checks')
