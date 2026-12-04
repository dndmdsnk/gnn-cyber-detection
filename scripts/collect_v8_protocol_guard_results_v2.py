"""Collect existing guard-run results. No Java execution, rebuild, or PCAP scan."""
import argparse,csv,json,hashlib,zipfile,sys
from pathlib import Path
from datetime import datetime
from decimal import Decimal, InvalidOperation

def integer(value):
 try:
  number=Decimal(str(value).strip())
 except InvalidOperation as error:
  raise ValueError(f"Invalid numeric field: {value!r}") from error
 if not number.is_finite() or number != number.to_integral_value():
  raise ValueError(f"Expected a finite whole number: {value!r}")
 return int(number)

MARKERS=['LEGACY_CONTEXT_MISSING','PAYLOAD_EXPERIMENT_UNSUPPORTED_PACKET','PAYLOAD_EXPERIMENT_FRAGMENT_FALLBACK']
def sha(p):
 with p.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()
def read_csv(path):
 with path.open(encoding='utf-8-sig',newline='') as h:
  reader=csv.DictReader(h)
  if not reader.fieldnames or len(reader.fieldnames)!=95 or len(set(reader.fieldnames))!=95:raise ValueError('Unexpected CSV schema: '+str(path))
  rows=list(reader)
  if any(None in r or None in r.values() or r['Export Metadata Version']!='payload_candidate_v8' for r in rows):raise ValueError('Malformed CSV or unexpected metadata')
  return rows

def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument('--run-dir',type=Path,default=Path(r'D:\gnn-cyber-detection\artifacts\exporter_audit\v8_protocol_guard_20261203_164601_805760'))
 args=parser.parse_args();run=args.run_dir.resolve()
 files={};monday=[];tuesday=[]
 def track(p):
  if not p.is_file():raise FileNotFoundError(p)
  files[p]=sha(p);return p
 def warnings(p):
  text=track(p).read_text(encoding='utf-8',errors='replace');return {m:text.count(m) for m in MARKERS}
 jar=track(run/'CICFlowMeter-v8-protocol-guard.jar')
 track(run/'PacketReader.java');track(run/'compile.log')
 for name in TASKS:
  counts=warnings(run/(name+'_export.log'))
  csvs=list((run/'flows'/name).glob('*.csv'))
  if len(csvs)!=1:raise ValueError('Expected one CSV for '+name)
  read_csv(track(csvs[0]))
  blocked=bool(counts[MARKERS[0]] or counts[MARKERS[1]])
  entry={'task':name,'log_markers':counts,'valid_result':not blocked}
  report=run/(name+'_comparison.json')
  if not blocked:
   r=json.loads(track(report).read_text(encoding='utf-8'))
   if r['candidate_jar_sha256']!=files[jar]:raise ValueError('Comparison JAR hash differs')
   entry.update(reference_flows=r['reference_flows'],summary=r['summary'],exact_75_feature_matches=sum(x.get('exactly_equal_float32_features')==75 for x in r['records']))
  else:entry['status']='blocked_by_exporter_warning'
  monday.append(entry)
 for x in FIXTURES:
  name='tuesday_'+str(x['original_record']);counts=warnings(run/(name+'_export.log'))
  rows=read_csv(track(run/name/(name+'.pcap_Flow.csv')));hits=[]
  for row in rows:
   key=[integer(row['Protocol']),row['Src IP'],integer(row['Src Port']),row['Dst IP'],integer(row['Dst Port'])]
   if key==x['key']:
    hits.append([integer(row[n]) for n in ['Export Flow Start Unix Us','Export Flow Last Seen Unix Us','Flow Duration','Total Fwd Packet','Total Bwd packets','Total Length of Fwd Packet','Total Length of Bwd Packet']])
  expected=[x['start_us'],x['end_us'],x['end_us']-x['start_us'],x['fwd_packets'],x['bwd_packets'],x['original_fwd_bytes'],x['original_bwd_bytes']]
  tuesday.append({'original_record':x['original_record'],'log_markers':counts,'expected':expected,'candidate_segments':hits,'passed':hits==[expected] and not any(counts.values()),'full_feature_parity_tested':False})
 counts=warnings(run/'icmp_probe_export.log')
 rows=read_csv(track(run/'icmp_probe/icmp_quoted_udp.pcap_Flow.csv'))
 transport_rows=sum(integer(row['Protocol']) in (6,17) for row in rows)
 probe={'tcp_udp_rows':transport_rows,'total_rows':len(rows),'log_markers':counts,'passed':transport_rows==0 and not any(counts.values()),'scope':'No TCP/UDP rows from the three quoted-UDP ICMP packets; no ICMP detection claim.'}
 report={'status':'existing_outputs_collected_and_rechecked','candidate_jar_sha256':files[jar],
 'source_run':str(run),'monday_tasks':monday,'tuesday_examples':tuesday,'tuesday_core_matches':sum(x['passed'] for x in tuesday),
 'icmp_quoted_udp_probe':probe,'full_exporter_compatibility_established':False,'fragment_semantics_validated':False,
 'model_inference_performed':False,'candidate_rebuilt':False,'pcap_scanned':False,
 'native_exit_codes_recovered':False,'note':'Checks recomputed from existing CSVs/logs. Original runner stopped at csv module name shadowing after exporting ICMP probe.'}
 out=run/('collected_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
 summary=out/'protocol_guard_report.json';summary.write_text(json.dumps(report,indent=2),encoding='utf-8')
 for p,expected in files.items():
  if sha(p)!=expected:raise ValueError('Input changed during collection: '+str(p))
 hashes=out/'collected_file_hashes.json';hashes.write_text(json.dumps({p.relative_to(run).as_posix():h for p,h in files.items()},indent=2),encoding='utf-8')
 bundle=out/'v8_protocol_guard_results.zip'
 with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
  for p in files:
   if p!=jar:z.write(p,p.relative_to(run))
  for p in (summary,hashes,Path(__file__).resolve()):z.write(p,p.name)
 print('COLLECTION COMPLETE — no exporter rerun')
 print('Tuesday core matches:',report['tuesday_core_matches'],'/ 9')
 print('ICMP quoted-UDP check:',probe['passed'])
 print('Upload:',bundle)
TASKS=['v5_failed_audit_regression','previous_udp_development','previous_short_tcp','tcp_60537','tcp_39778','v6_holdout_now_regression','udp_padding_development']
FIXTURES=[{'original_record': 330343, 'export_record': 330427, 'key': [17, '192.168.10.12', 33230, '255.255.255.255', 3289], 'start_us': 1499180811880972, 'end_us': 1499180811880990, 'fwd_packets': 13, 'bwd_packets': 0, 'original_fwd_bytes': 195, 'original_bwd_bytes': 0, 'export_fwd_bytes': 234, 'export_bwd_bytes': 0}, {'original_record': 315104, 'export_record': 315101, 'key': [17, '192.168.10.12', 40042, '255.255.255.255', 3289], 'start_us': 1499180846146172, 'end_us': 1499180846146194, 'fwd_packets': 13, 'bwd_packets': 0, 'original_fwd_bytes': 195, 'original_bwd_bytes': 0, 'export_fwd_bytes': 234, 'export_bwd_bytes': 0}, {'original_record': 291185, 'export_record': 291224, 'key': [17, '192.168.10.12', 40183, '255.255.255.255', 3289], 'start_us': 1499183568501380, 'end_us': 1499183568501398, 'fwd_packets': 13, 'bwd_packets': 0, 'original_fwd_bytes': 195, 'original_bwd_bytes': 0, 'export_fwd_bytes': 234, 'export_bwd_bytes': 0}, {'original_record': 261040, 'export_record': 261043, 'key': [6, '1.193.219.24', 443, '192.168.10.17', 39089], 'start_us': 1499197016278116, 'end_us': 1499197016280825, 'fwd_packets': 2, 'bwd_packets': 1, 'original_fwd_bytes': 258, 'original_bwd_bytes': 0, 'export_fwd_bytes': 258, 'export_bwd_bytes': 6}, {'original_record': 279402, 'export_record': 390171, 'key': [6, '1.193.219.24', 443, '192.168.10.17', 39089], 'start_us': 1499197016280829, 'end_us': 1499197017108756, 'fwd_packets': 2, 'bwd_packets': 3, 'original_fwd_bytes': 258, 'original_bwd_bytes': 0, 'export_fwd_bytes': 258, 'export_bwd_bytes': 18}, {'original_record': 316009, 'export_record': 289877, 'key': [6, '101.69.185.254', 443, '192.168.10.14', 55213], 'start_us': 1499189310386387, 'end_us': 1499189317323180, 'fwd_packets': 4, 'bwd_packets': 1, 'original_fwd_bytes': 152, 'original_bwd_bytes': 0, 'export_fwd_bytes': 152, 'export_bwd_bytes': 6}, {'original_record': 345579, 'export_record': 384749, 'key': [6, '1.9.56.9', 80, '192.168.10.5', 55781], 'start_us': 1499178125154340, 'end_us': 1499178125154415, 'fwd_packets': 1, 'bwd_packets': 1, 'original_fwd_bytes': 0, 'original_bwd_bytes': 0, 'export_fwd_bytes': 6, 'export_bwd_bytes': 6}, {'original_record': 361950, 'export_record': 388362, 'key': [6, '1.9.56.9', 80, '192.168.10.9', 4091], 'start_us': 1499178608348633, 'end_us': 1499178608348772, 'fwd_packets': 1, 'bwd_packets': 1, 'original_fwd_bytes': 0, 'original_bwd_bytes': 0, 'export_fwd_bytes': 6, 'export_bwd_bytes': 6}, {'original_record': 179463, 'export_record': 179461, 'key': [6, '101.69.185.254', 443, '192.168.10.14', 55212], 'start_us': 1499189310451476, 'end_us': 1499189310768979, 'fwd_packets': 2, 'bwd_packets': 1, 'original_fwd_bytes': 38, 'original_bwd_bytes': 0, 'export_fwd_bytes': 44, 'export_bwd_bytes': 6}]
if __name__=='__main__':
 try:main()
 except Exception as e:print('COLLECTION STOPPED:',e,file=sys.stderr);sys.exit(1)
