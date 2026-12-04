"""Independent packet-count replay of the reviewed experimental flow lifecycle."""
import argparse,csv,hashlib,io,json,socket,struct,zipfile
from collections import Counter
from decimal import Decimal
from pathlib import Path

def integer(s):
 d=Decimal(str(s))
 if not d.is_finite() or d!=d.to_integral_value():raise ValueError(s)
 return int(d)

def audit(capture,bundle):
 raw=capture.read_bytes()
 if hashlib.sha256(raw).hexdigest()!='f7b0dbfeb50f2538320e479c2589f7d57811d6d1e5de144831a91834aa844ffd':raise ValueError('Not reviewed capture')
 endian={b'\xd4\xc3\xb2\xa1':'<',b'\xa1\xb2\xc3\xd4':'>'}[raw[:4]]
 active={};completed=[];omitted=[];position=24;frames=0
 while position<len(raw):
  sec,us,n,wire=struct.unpack_from(endian+'IIII',raw,position);position+=16
  b=raw[position:position+n];position+=n;frames+=1;t=sec*1000000+us
  ip=14;kind=int.from_bytes(b[12:14],'big')
  while kind in (0x8100,0x88a8,0x9100):kind=int.from_bytes(b[ip+2:ip+4],'big');ip+=4
  assert kind==0x800
  proto=b[ip+9];transport=ip+(b[ip]&15)*4
  src=socket.inet_ntoa(b[ip+12:ip+16]);dst=socket.inet_ntoa(b[ip+16:ip+20])
  sp,dp=struct.unpack_from('!HH',b,transport)
  key=(src,dst,sp,dp,proto);reverse=(dst,src,dp,sp,proto)
  existing=key if key in active else reverse if reverse in active else None
  if existing is None:active[key]=[t,t,1,0];continue
  flow=active[existing]
  if t-flow[0]>120000000:
   (completed if flow[2]+flow[3]>1 else omitted).append((existing,*flow))
   active[existing]=[t,t,int(key==existing),int(key!=existing)]
  else:
   flow[1]=t;flow[2 if key==existing else 3]+=1
   if proto==6 and b[transport+13]&1:
    completed.append((existing,*flow));del active[existing]
 for key,flow in active.items():(completed if flow[2]+flow[3]>1 else omitted).append((key,*flow))
 with zipfile.ZipFile(bundle) as z:
  name=next(n for n in z.namelist() if n.endswith('.csv'))
  data=z.read(name);rows=list(csv.DictReader(io.StringIO(data.decode('utf-8-sig'))))
 observed=Counter()
 for r in rows:
  key=(r['Src IP'],r['Dst IP'],integer(r['Src Port']),integer(r['Dst Port']),integer(r['Protocol']))
  observed[(key,integer(r['Export Flow Start Unix Us']),integer(r['Export Flow Last Seen Unix Us']),integer(r['Total Fwd Packet']),integer(r['Total Bwd packets']))]+=1
 expected=Counter(completed)
 total=sum(integer(r['Total Fwd Packet'])+integer(r['Total Bwd packets']) for r in rows)
 report={'input_packets':frames,'csv_flow_rows':len(rows),'csv_physical_lines':len(data.splitlines()),
  'csv_forward_packets':sum(integer(r['Total Fwd Packet']) for r in rows),
  'csv_backward_packets':sum(integer(r['Total Bwd packets']) for r in rows),
  'csv_packet_total':total,'packets_not_represented_in_csv':frames-total,
  'independent_replay_exportable_flows':len(completed),'independent_replay_omitted_singleton_flows':len(omitted),
  'omitted_packet_count':sum(f+b for _,s,e,f,b in omitted),
  'expected_flow_records_missing':sum((expected-observed).values()),
  'unexpected_csv_flow_records':sum((observed-expected).values()),
  'all_flow_keys_times_and_packet_counts_match':observed==expected,
  'scope':'Reviewed small filtered fixture; counting lifecycle only, not feature or model compatibility',
  'model_inference_performed':False,'full_exporter_compatibility_established':False}
 report['packet_accounting_passed']=observed==expected and total+report['omitted_packet_count']==frames
 return report
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--capture',type=Path,required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 report=audit(a.capture,a.bundle)
 with a.output.open('x',encoding='utf-8') as f:json.dump(report,f,indent=2)
 print(json.dumps(report,indent=2))
