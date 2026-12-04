"""Prepare an isolated classic-PCAP copy containing supported IPv4 TCP/UDP packets.
Packet eligibility only: does not establish exporter/model compatibility or flow completeness.
"""
import argparse,hashlib,json,socket,struct,sys,time,zipfile
from pathlib import Path
from collections import Counter
from datetime import datetime
POLICY='ipv4_tcp_udp_unfragmented_v1'

def classify(b):
 def result(reason,**fields):return {'reason':reason,**fields}
 if len(b)<14:return result('short_ethernet')
 o=14;kind=int.from_bytes(b[12:14],'big')
 while kind in (0x8100,0x88a8,0x9100):
  if len(b)<o+4:return result('short_vlan')
  kind=int.from_bytes(b[o+2:o+4],'big');o+=4
 if kind!=0x800:return result('unsupported_ipv6' if kind==0x86dd else 'unsupported_ether_type',ether_type=kind)
 if len(b)<o+20:return result('short_ipv4')
 version=b[o]>>4;ihl=(b[o]&15)*4;total=int.from_bytes(b[o+2:o+4],'big')
 meta={'protocol':b[o+9],'source_ip':socket.inet_ntoa(b[o+12:o+16]),'destination_ip':socket.inet_ntoa(b[o+16:o+20])}
 if version!=4 or ihl<20 or total<ihl or len(b)<o+ihl:return result('invalid_ipv4_header',**meta)
 fragment=int.from_bytes(b[o+6:o+8],'big')
 if fragment&0x3fff:return result('fragmented_ipv4',**meta)
 if o+total>len(b):return result('truncated_ipv4',**meta)
 if meta['protocol'] not in (6,17):return result('unsupported_ipv4_protocol',**meta)
 t=o+ihl;minimum=20 if meta['protocol']==6 else 8
 if total-ihl<minimum or len(b)<t+minimum:return result('short_transport_header',**meta)
 th=(b[t+12]>>4)*4 if meta['protocol']==6 else 8
 if th<minimum or total-ihl<th:return result('invalid_transport_header',**meta)
 declared=total-ihl if meta['protocol']==6 else int.from_bytes(b[t+4:t+6],'big')
 if declared<th or declared>total-ihl:return result('invalid_udp_length',**meta)
 return result('accepted_tcp' if meta['protocol']==6 else 'accepted_udp',**meta)

def process(source,output_root):
 source=source.resolve();before=source.stat()
 out=output_root/('supported_capture_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(parents=True,exist_ok=False)
 partial=out/'supported_packets.pcap.partial';excluded=out/'excluded_packets.jsonl'
 counts=Counter();digest=hashlib.sha256();written=hashlib.sha256();n=0;accepted=0;last=time.monotonic()
 with source.open('rb') as h,partial.open('xb') as w,excluded.open('x',encoding='utf-8') as log:
  gh=h.read(24);digest.update(gh)
  fmt={b'\xd4\xc3\xb2\xa1':('<',1000000),b'\xa1\xb2\xc3\xd4':('>',1000000),b'\x4d\x3c\xb2\xa1':('<',1000000000),b'\xa1\xb2\x3c\x4d':('>',1000000000)}
  if len(gh)!=24 or gh[:4] not in fmt:raise ValueError('Classic PCAP required; pcapng is not supported here')
  order,res=fmt[gh[:4]]
  if struct.unpack(order+'I',gh[20:24])[0]&0xffff!=1:raise ValueError('Ethernet PCAP required')
  w.write(gh);written.update(gh)
  while True:
   rh=h.read(16)
   if not rh:break
   if len(rh)!=16:raise ValueError('Truncated PCAP record header')
   sec,fraction,cap,wire=struct.unpack(order+'IIII',rh)
   if cap>16*1024*1024 or cap>wire or fraction>=res:raise ValueError('Invalid PCAP record length/timestamp')
   b=h.read(cap)
   if len(b)!=cap:raise ValueError('Truncated PCAP record data')
   digest.update(rh);digest.update(b);n+=1
   decision=classify(b);reason=decision['reason'];counts[reason]+=1
   if reason.startswith('accepted_'):
    w.write(rh);w.write(b);written.update(rh);written.update(b);accepted+=1
   else:
    log.write(json.dumps({'source_frame':n,'epoch_seconds':sec,'timestamp_fraction':fraction,'timestamp_resolution':res,'captured_length':cap,'wire_length':wire,**decision})+'\n')
   now=time.monotonic()
   if now-last>=5:
    print(f'Read {h.tell()/before.st_size:.1%}; packets {n:,}; accepted {accepted:,}',flush=True);last=now
 after=source.stat()
 if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('Input changed during processing')
 final=out/'supported_packets.pcap';partial.rename(final)
 report={'status':'packet_policy_preparation_complete','policy':POLICY,'input_file':str(source),'input_sha256':digest.hexdigest(),
  'output_file':str(final),'output_sha256':written.hexdigest(),'input_packets':n,'accepted_packets':accepted,'excluded_packets':n-accepted,
  'counts_by_reason':dict(counts),'accounting_passed':sum(counts.values())==n,'input_modified':False,
  'accepted_packet_bytes_and_timestamps_preserved':True,'payload_lengths_rewritten':False,'packet_checksums_validated':False,
  'flow_completeness_guaranteed':False,'exporter_run':False,'model_inference_performed':False,'model_inference_approved':False,
  'full_exporter_compatibility_established':False,
  'limitations':['Exclusion means unsupported or malformed, not benign or malicious.',
   'IPv6, ICMP and other protocols are outside this initial packet policy.',
   'No fragment reassembly. Filtering may remove parts of otherwise related communication; complete flows/windows are not guaranteed.',
   'Passing this policy does not resolve historical payload/header differences or approve model inference.',
   'IPv4 and transport checksums are not validated. Ethernet trailing bytes are preserved.']}
 reportpath=out/'packet_policy_report.json';reportpath.write_text(json.dumps(report,indent=2),encoding='utf-8')
 bundle=out/'supported_capture_results.zip'
 with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
  z.write(reportpath,reportpath.name);z.write(excluded,excluded.name)
 print(json.dumps(report,indent=2));print('Upload:',bundle)
 return report

def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--input',type=Path,default=Path(r'D:\gnn-cyber-detection\tools\CICFlowMeter_payload_candidate_v8\fixtures\padding_context.pcap'))
 p.add_argument('--output-root',type=Path,default=Path(r'D:\gnn-cyber-detection\artifacts\exporter_audit'))
 a=p.parse_args();process(a.input,a.output_root)
if __name__=='__main__':
 try:main()
 except Exception as e:print('PACKET POLICY STOPPED:',e,file=sys.stderr);sys.exit(1)
