"""Local tests of alignment/metrics, not trained-model validation."""
import json
import sqlite3
import unittest
import numpy as np
import run_sensitivity as audit
from verify_long import ALIASES

class AuditTests(unittest.TestCase):
    def config(self):
        names=[f'feature_{i}' for i in range(75)]
        return {'input_features':names,'output_features':names,'parameters':{n:{'keep_value':True,'keep_missing_indicator':False,'log1p_imputation_mean':0.0,'scale_after_mean_imputation':1.0} for n in names}}
    def database(self, corrupt=False):
        db=sqlite3.connect(':memory:')
        db.execute('CREATE TABLE rows(side TEXT,record INTEGER,sig TEXT,eligible INTEGER,raw TEXT,vec BLOB)')
        db.execute('CREATE TABLE groups(sig TEXT,no INTEGER,ne INTEGER)')
        config=self.config()
        # Insert in a deliberately different order; record identity must be retained.
        for record,ts,duration,residual in [(20,'03/07/2017 08:59:59',500000,800000),(3,'03/07/2017 09:00:02',10,100000)]:
            a={name:'0' for name in config['input_features']}
            a.update(Timestamp=ts,**{'Source IP':'192.168.10.1','Destination IP':'192.168.10.2','Flow Duration':str(duration)})
            b={ALIASES.get(k,k):v for k,v in a.items()}
            start=audit.times.__globals__['original_us'](ts)+audit.OFFSET_US+residual
            b.update({'Export Flow Start Unix Us':str(start),'Export Flow Last Seen Unix Us':str(start+duration),'Export Metadata Version':'legacy_candidate_v7'})
            if record==3:b['feature_0']='1'
            va=np.asarray(audit.transform(a,config,False),dtype='<f4').tobytes()
            vb=np.asarray(audit.transform(b,config,True),dtype='<f4').tobytes()
            if corrupt:vb=np.ones(75,dtype='<f4').tobytes()
            db.execute('INSERT INTO groups VALUES(?,1,1)',(str(record),))
            for side,rec,row,blob in [('original',record,a,va),('export',record+100,b,vb)]:
                db.execute('INSERT INTO rows VALUES(?,?,?,1,?,?)',(side,rec,str(record),json.dumps(row),blob))
        # Ambiguous and invalid rows do not enter the cohort.
        db.execute("INSERT INTO groups VALUES('ambiguous',2,1)")
        db.execute("INSERT INTO groups VALUES('invalid',1,1)")
        for side in ['original','export']:
            db.execute('INSERT INTO rows VALUES(?,?,?,0,?,?)',(side,900,'invalid','{}',None))
        db.commit();return db,config
    def test_staging_boundary_and_features(self):
        source,config=self.database();target=sqlite3.connect(':memory:')
        result=audit.stage_pairs(source,target,config,expected=2)
        self.assertEqual(result,{'pairs':2,'changed_completion_windows':1,'feature_mismatch_pairs_at_1e_6':1})
        rows=target.execute('SELECT original_record,export_record,wa,wb FROM pairs ORDER BY original_record').fetchall()
        self.assertEqual([(x[0],x[1]) for x in rows],[(3,103),(20,120)])
        self.assertEqual(rows[1][3]-rows[1][2],300000000)
        self.assertEqual(rows[0][3],rows[0][2])
        for letter,(wc,vc) in audit.SCENARIOS.items():
            seen=[]
            for (w,) in target.execute(f'SELECT DISTINCT {wc} FROM pairs'):
                seen.extend(r[0] for r in target.execute(f'SELECT original_record FROM pairs WHERE {wc}=? ORDER BY original_record',(w,)))
            self.assertEqual(sorted(seen),[3,20])
    def test_reject_modified_vectors(self):
        source,config=self.database(corrupt=True)
        with self.assertRaisesRegex(ValueError,'Stored vector'):audit.stage_pairs(source,sqlite3.connect(':memory:'),config,2)
    def test_threshold_equality_and_flip_direction(self):
        t=audit.THRESHOLD
        r=audit.score_summary(np.array([t,0.1,0.9]),np.array([t-0.01,t,0.9]))
        self.assertEqual(r['decision_flips'],2)
        self.assertEqual(r['flagged_to_unflagged'],1)
        self.assertEqual(r['unflagged_to_flagged'],1)
    def test_identity_scores(self):
        a=np.array([0.1,0.9]);r=audit.score_summary(a,a)
        self.assertEqual(r['decision_flips'],0);self.assertEqual(r['maximum_absolute_score_change'],0)
    def test_nan_rejected(self):
        with self.assertRaises(ValueError):audit.score_summary(np.array([np.nan]),np.array([0.1]))
    def test_node_identity_not_position(self):
        old=np.array(['a','b']);new=np.array(['b','a','c'])
        x=np.array([[1,2],[3,4]],dtype=np.float32);y=np.array([[3,4],[1,2],[0,0]],dtype=np.float32)
        r=audit.graph_difference(old,x,np.array([1,2]),new,y,np.array([2,3]))
        self.assertEqual(r['common_node_max_absolute_feature_change'],0)
        self.assertEqual(r['nodes_added'],1);self.assertEqual(r['flow_records_removed'],1);self.assertEqual(r['flow_records_added'],1)
    def test_empty_graph_snapshot(self):
        r=audit.graph_difference(np.array([],dtype=str),np.empty((0,152)),np.array([],dtype=int),np.array(['a']),np.zeros((1,152)),np.array([1]))
        self.assertIsNone(r['common_node_max_absolute_feature_change']);self.assertEqual(r['nodes_added'],1)

if __name__=='__main__':unittest.main()
