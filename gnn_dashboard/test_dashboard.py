import base64,io,json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import server as s

class DashboardTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();s.ROOT=Path(self.tmp.name);p=s.ROOT/'artifacts/preprocessing';p.mkdir(parents=True);(p/'numeric_preprocessor.json').write_text(json.dumps({'input_features':['Flow Duration']}))
 def tearDown(self):self.tmp.cleanup()
 def payload(self,extra=''):
  csv='Flow Duration,Source IP,Destination IP,window_start,window_end,source_file,source_record'+extra+'\n1,192.168.10.1,8.8.8.8,2017-07-06 09:20:00,2017-07-06 09:25:00,file.csv,1'+(',BENIGN' if extra else '')+'\n'
  return dict(upload_base64=base64.b64encode(csv.encode()).decode(),internal_cidrs='192.168.10.0/24',complete_window=True)
 def test_snapshot(self):
  p,out,n=s.prepare_input(self.payload());self.assertTrue(p.exists());self.assertEqual(n,['192.168.10.0/24'])
 def test_confirmation(self):
  p=self.payload();p['complete_window']=False
  with self.assertRaises(ValueError):s.prepare_input(p)
 def test_labels_rejected(self):
  with self.assertRaises(ValueError):s.prepare_input(self.payload(',Label'))
 def test_unknown_path(self):
  with self.assertRaises(ValueError):s.prepare_input(dict(input_path='../anything',internal_cidrs='192.168.10.0/24',complete_window=True))
 def fixture(self,count=1):
  p=s.ROOT/'artifacts/csv_inference/prepared_csv_test';p.mkdir(parents=True)
  summary=dict(status='passed',flagged_flows=count,unflagged_flows=1,input_rows=2,threshold=.8,checkpoint_sha256='c',decision_policy_sha256='p')
  a=dict(window_start='a',window_end='b',source_ip='10.0.0.1',destination_ip='192.168.10.1',protocol=6,destination_port=80,attack_score=.9,checkpoint_sha256='c',decision_policy_sha256='p')
  (p/'summary.json').write_text(json.dumps(summary));(p/'alerts.jsonl').write_text(json.dumps(a)+'\n');return p,a
 def test_result_scope(self):
  p,a=self.fixture();out=s.ROOT/'out';out.mkdir();r=s.collect_result(p,out,['192.168.10.0/24']);self.assertEqual(r['directions']['external_to_internal'],1);self.assertEqual(r['groups'][0]['flow_count'],1)
 def test_zero_alerts(self):
  p,a=self.fixture();x=json.loads((p/'summary.json').read_text());x.update(flagged_flows=0,unflagged_flows=2);(p/'summary.json').write_text(json.dumps(x));(p/'alerts.jsonl').write_text('');out=s.ROOT/'out';out.mkdir();r=s.collect_result(p,out,['192.168.10.0/24']);self.assertEqual(r['alerts'],[])
 def test_mismatched_counts(self):
  p,a=self.fixture(2)
  with self.assertRaises(ValueError):s.collect_result(p,s.ROOT,['192.168.10.0/24'])
 def test_grouping(self):
  _,a=self.fixture();g,d=s.aggregate([a,a],['192.168.10.0/24']);self.assertEqual(g[0]['flow_count'],2)
 def test_worker_invokes_real_script_contract(self):
  p,a=self.fixture();out=s.ROOT/'run';out.mkdir();input=out/'input_flows.csv';input.write_text('test')
  class Proc:
   stdout=io.StringIO('Running frozen model...\nResults saved: '+str(p)+'\n')
   def wait(self):return 0
  with patch.object(s.subprocess,'Popen',return_value=Proc()) as popen:
   s.worker(input,out,['192.168.10.0/24']);self.assertEqual(s.STATE['status'],'complete');self.assertIn('--device',popen.call_args.args[0]);self.assertEqual(popen.call_args.args[0][-1],'cpu')

if __name__=='__main__':unittest.main()
