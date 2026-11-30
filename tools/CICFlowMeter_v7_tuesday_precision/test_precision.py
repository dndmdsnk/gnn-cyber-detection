import tempfile,sqlite3,json,struct,csv,gzip
from pathlib import Path
import run_precision_audit as a
assert a.relation('2.72E+07','27220170')=='scientific_rounding_interior'
assert a.relation('2.72E+07','27250000')=='scientific_rounding_boundary'
assert a.relation('2.72E+07','27250001')=='outside_rounding_interval'
assert a.relation('27200000','27220170')=='outside_rounding_interval'
assert a.relation('-1','0')=='outside_rounding_interval'
assert a.relation('NaN','0')=='invalid_numeric'
with tempfile.TemporaryDirectory() as tmp:
 db=sqlite3.connect(':memory:');db.execute('CREATE TABLE rows(side,record,sig,eligible,protocol,raw,vec)')
 def add(side,n,port,byte,duration=100,feature=0):
  sig=json.dumps([6,'a',port,'b',80,duration,2,2,int(float(byte)),20])
  raw={'Label':'FTP-Patator','Flow Duration':str(duration),'Total Fwd Packets':'2','Total Backward Packets':'2','Total Length of Fwd Packets':byte,'Total Length of Bwd Packets':'20','Flow IAT Max':str(feature)}
  if side=='export':raw={a.ALIASES.get(k,k):v for k,v in raw.items()}
  db.execute('INSERT INTO rows VALUES(?,?,?,?,?,?,?)',(side,n,sig,1,'6',json.dumps(raw),struct.pack('<75f',float(feature),*([0]*74))))
 # One unique relaxed pair; two originals compete for one export; exact pair competes with relaxed original.
 add('original',1,1,'1.00E+06');add('export',1,1,'1000100')
 add('original',2,2,'1.00E+06');add('original',3,2,'1.00E+06');add('export',2,2,'1000100')
 add('original',4,3,'1.00E+06');add('original',5,3,'1000100');add('export',3,3,'1000100')
 add('original',6,4,'20',feature=10);add('export',4,4,'20',feature=11)
 db.execute("CREATE TABLE groups AS SELECT sig,SUM(side='original') no,SUM(side='export') ne FROM rows GROUP BY sig")
 out=Path(tmp);r=a.candidate_audit(db,out,100)
 assert r['candidate_statistics']['mutually_unique_exploratory_pairs']==1,r
 assert r['candidate_statistics']['original_unmatched_ambiguous_interval_candidates']==3,r
 r=a.classify_pairs(db,out,['Flow IAT Max']+['unused'+str(i) for i in range(74)])
 assert r['pair_classifications']['remaining_differences']==1,r
 assert r['pair_classifications']['within_original_feature_tolerance']==1,r
 with gzip.open(out/'precision_candidate_pairs.csv.gz','rt') as f:
  rows=list(csv.DictReader(f));assert len(rows)==1 and rows[0]['identity_validated']=='False'
 out2=out/'capped';out2.mkdir();r=a.candidate_audit(db,out2,1)
 assert r['candidate_statistics']['groups_skipped_product_limit']==2,r
print('PASS: interval interior/boundaries, exact integers, missing values, mutual uniqueness, all-row ambiguity, strict classification, skipped groups and output')
