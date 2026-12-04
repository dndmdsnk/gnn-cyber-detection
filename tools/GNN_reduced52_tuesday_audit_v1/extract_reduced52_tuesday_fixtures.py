"""Streaming extraction for the frozen 24-reference reduced-feature audit."""
import argparse,hashlib,ipaddress,json,struct,sys,zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path
PCAP_SHA='6a1477e2a74e19705fb954714d5cc77a2b7e641e15a04f444015bbc9bf014ca2'
REF_SHA='a21caf1d7130aff8c2af04c117a617787df832e410b86e87b7a99dfc5997c032'
MAGIC={b'\xd4\xc3\xb2\xa1':('<',1000000),b'\xa1\xb2\xc3\xd4':('>',1000000),b'\x4d\x3c\xb2\xa1':('<',1000000000),b'\xa1\xb2\x3c\x4d':('>',1000000000)}
def digest_file(path):
 with path.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()

def decode(packet, selected_addresses):
    if len(packet) < 14:
        raise ValueError('Short Ethernet frame')
    offset, kind = 14, struct.unpack_from('!H', packet, 12)[0]
    while kind in (0x8100, 0x88a8, 0x9100):
        if len(packet) < offset+4:
            raise ValueError('Short VLAN header')
        kind = struct.unpack_from('!H', packet, offset+2)[0]; offset += 4
    if kind != 0x0800:
        return None, 'non_ipv4'
    if len(packet) < offset+20:
        raise ValueError('Short IPv4 header')
    ihl = (packet[offset] & 15)*4
    total = struct.unpack_from('!H', packet, offset+2)[0]
    if packet[offset] >> 4 != 4 or ihl < 20 or total < ihl or len(packet) < offset+ihl:
        raise ValueError('Invalid IPv4 header')
    a, b = packet[offset+12:offset+16], packet[offset+16:offset+20]
    proto = packet[offset+9]
    if struct.unpack_from('!H', packet, offset+6)[0] & 0x3fff:
        if proto in (6, 17) and (a, b) in selected_addresses:
            return None, 'selected_address_pair_fragments'
        return None, 'fragmented_ipv4_skipped'
    if len(packet) < offset+total:raise ValueError('Truncated IPv4 packet')
    if proto not in (6, 17):
        return None, 'other_ipv4_protocol'
    start = offset+ihl
    minimum = 20 if proto == 6 else 8
    if total < ihl+minimum or len(packet) < start+minimum:
        raise ValueError('Short TCP/UDP header')
    ap, bp = struct.unpack_from('!HH', packet, start)
    header = (packet[start+12] >> 4)*4 if proto == 6 else 8
    if header < minimum or total < ihl+header or len(packet) < start+header:
        raise ValueError('Invalid transport header length')
    payload = None
    if proto == 17:
        udp_size = struct.unpack_from('!H', packet, start+4)[0]
        if udp_size < 8 or udp_size > total-ihl or len(packet) < offset+total:
            raise ValueError('Invalid/truncated UDP packet')
        payload = udp_size-8
    return (a, ap, b, bp, proto, header, payload), 'ipv4_tcp' if proto == 6 else 'ipv4_udp'

def extract(source,output,references,enforce_hash=True,fragment_guard=None):
    lookup,addresses=set(),set()
    coverage=Counter();owners={}
    for ref_index,r in enumerate(references):
        a,ap,b,bp=r['endpoints'];proto=r['protocol']
        a,b=ipaddress.IPv4Address(a).packed,ipaddress.IPv4Address(b).packed
        lookup.update(((a,ap,b,bp,proto),(b,bp,a,ap,proto)));addresses.update(((a,b),(b,a)))
        owners[(a,ap,b,bp,proto)]=owners[(b,bp,a,ap,proto)]=ref_index
    counts,digest=Counter(),hashlib.sha256()
    previous,last_written=None,0
    before=source.stat()
    with source.open('rb') as handle,output.open('xb') as out:
        header=handle.read(24)
        if len(header)!=24 or header[:4] not in MAGIC:raise ValueError('Use classic compatibility PCAP')
        order,resolution=MAGIC[header[:4]]
        major,minor,_,_,snaplen,link=struct.unpack(order+'HHIIII',header[4:])
        if (major,minor)!=(2,4) or link&0xffff!=1:raise ValueError('Expected Ethernet PCAP v2.4')
        digest.update(header);out.write(header)
        while True:
            rh=handle.read(16)
            if not rh:break
            if len(rh)!=16:raise ValueError('Truncated PCAP record header')
            sec,fraction,size,wire=struct.unpack(order+'IIII',rh)
            if size>min(snaplen,wire,16*1024*1024) or fraction>=resolution:raise ValueError('Invalid PCAP record')
            packet=handle.read(size)
            if len(packet)!=size:raise ValueError('Truncated packet')
            digest.update(rh);digest.update(packet);counts['scanned_packets']+=1
            frame=counts['scanned_packets']
            if frame%1000000==0:print(f'Fixture extraction: {frame:,} packets scanned...',flush=True)
            if fragment_guard is not None and fragment_guard.consume_if_fragment(frame,rh,packet):
                counts['reviewed_unrelated_fragment_packets']+=1
                continue
            data,category=decode(packet,addresses);counts[category]+=1
            if category=='selected_address_pair_fragments':
                with output.with_suffix('.fragment_frames.jsonl').open('a',encoding='utf-8') as evidence:
                    evidence.write(json.dumps({'source_frame':frame,'packet_sha256':hashlib.sha256(packet).hexdigest(),'packet_hex':packet.hex()})+'\n')
            if data is None:continue
            a,ap,b,bp,proto,hlen,payload=data
            if proto==6:previous=(frame,rh,packet)
            if (a,ap,b,bp,proto) not in lookup:continue
            coverage[owners[(a,ap,b,bp,proto)]]+=1
            if proto==17:
                if previous is None:raise ValueError('Selected UDP packet has no preceding IPv4 TCP context')
                if previous[0]>last_written:
                    out.write(previous[1]);out.write(previous[2]);last_written=previous[0]
                    counts['additional_context_tcp_packets']+=1
            if frame<=last_written:raise ValueError('Duplicate/reordered selected packet')
            out.write(rh);out.write(packet);last_written=frame
            counts['selected_tcp_packets' if proto==6 else 'selected_udp_packets']+=1
            if out.tell()>64*1024*1024:raise ValueError('Fixture exceeded 64 MiB; inspect sample scope')
    after=source.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('Input changed during scan')
    if enforce_hash and digest.hexdigest()!=PCAP_SHA:raise ValueError('Full source PCAP hash differs')
    if fragment_guard is not None:fragment_guard.finish()
    return {'status':'extraction_complete','source_sha256':digest.hexdigest(),'fixture_sha256':digest_file(output),
            'endpoint_packet_counts':[{'reference_index':i,'packets':coverage[i]} for i in range(len(references))],
            'counts':dict(counts),'packet_bytes_modified':False,'packet_order_preserved':True,
            'scope':'Unfragmented packets for 24 fixed endpoint pairs plus preceding IPv4 TCP context. Fragment involvement blocks export eligibility; not a complete graph window.'}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
 p.add_argument('--selection-dir',type=Path)
 a=p.parse_args();root=a.project_root.resolve()
 if a.selection_dir:
  selection=a.selection_dir if a.selection_dir.is_absolute() else root/a.selection_dir
 else:
  matches=[q.parent for q in (root/'artifacts/exporter_audit').glob('reduced52_tuesday_selection_*/selected_references.json') if digest_file(q)==REF_SHA]
  if not matches:raise ValueError('Reviewed reference file not found; use --selection-dir')
  selection=sorted(matches)[0]
 reference=selection/'selected_references.json'
 if digest_file(reference)!=REF_SHA:raise ValueError('References changed')
 refs=json.loads(reference.read_bytes())
 if len(refs)!=24:raise ValueError('Expected 24 frozen references')
 source=root/'data/raw/cicids2017/pcap/Tuesday-WorkingHours_compat.pcap'
 if not source.is_file():raise FileNotFoundError(source)
 out=root/'artifacts/exporter_audit'/('reduced52_tuesday_extraction_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
 out.mkdir(parents=True,exist_ok=False)
 (out/'selected_references.json').write_bytes(reference.read_bytes())
 partial=out/'endpoint_context.partial.pcap'
 print('Audit directory:',out,flush=True)
 print('Streaming Tuesday PCAP once. Progress is printed every 1,000,000 packets.',flush=True)
 try:
  report=extract(source,partial,refs)
  fragments=report['counts'].get('selected_address_pair_fragments',0)>0
  missing=any(x['packets']==0 for x in report['endpoint_packet_counts'])
  blocked=fragments or missing
  report.update(status='scope_review_required' if blocked else 'extraction_complete',
    selected_reference_sha256=REF_SHA,reference_count=24,export_eligible=not blocked,
    exporter_run=False,model_inference_performed=False,full_exporter_compatibility_established=False)
  final=out/('endpoint_context.review_only.pcap' if blocked else 'endpoint_context.pcap')
  partial.rename(final)
  report['fixture_file']=final.name
  (out/'extraction_report.json').write_bytes(json.dumps(report,indent=2).encode('utf-8'))
  bundle=out/'reduced52_tuesday_extraction_results.zip'
  with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
   for f in out.iterdir():
    if f!=bundle and f.is_file():z.write(f,f.name)
  print(json.dumps(report,indent=2));print('Upload:',bundle)
 except BaseException as e:
  (out/'extraction_failure.json').write_text(json.dumps({'status':'incomplete','error':str(e),'error_type':type(e).__name__,'partial_fixture_usable':False,'references_sha256':REF_SHA},indent=2),encoding='utf-8')
  print('Incomplete extraction retained at:',out,flush=True)
  raise
if __name__=='__main__':
 try:main()
 except Exception as e:print('EXTRACTION STOPPED:',e,file=sys.stderr);sys.exit(1)
