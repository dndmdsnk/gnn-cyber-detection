"""Bounded-memory, read-only packet evidence collection. Not an exporter or parity test."""
import argparse,collections,hashlib,ipaddress,json,struct,sys,zipfile
from datetime import datetime
from pathlib import Path
HERE=Path(__file__).resolve().parent
EXPECTED_SHA='e17f020123d1d1996ae388abf6dbf412cf05c0bb1bc70dc1c5bc9855b4dbc1f0'
MAGIC={b'\xd4\xc3\xb2\xa1':('<',1000000),b'\xa1\xb2\xc3\xd4':('>',1000000),b'\x4d\x3c\xb2\xa1':('<',1000000000),b'\xa1\xb2\x3c\x4d':('>',1000000000)}
LIMIT=150000

def packets(path,digest):
    with path.open('rb') as h:
        head=h.read(24);digest.update(head)
        if len(head)!=24 or head[:4] not in MAGIC:raise ValueError('Expected classic PCAP')
        endian,unit=MAGIC[head[:4]]
        if struct.unpack_from(endian+'I',head,20)[0]!=1:raise ValueError('Expected Ethernet PCAP')
        frame=0
        while True:
            rh=h.read(16)
            if not rh:break
            if len(rh)!=16:raise ValueError('Truncated PCAP record')
            sec,sub,cap,wire=struct.unpack(endian+'IIII',rh)
            if sub>=unit or cap>16*1024*1024:raise ValueError('Invalid PCAP record')
            body=h.read(cap)
            if len(body)!=cap:raise ValueError('Truncated packet')
            digest.update(rh);digest.update(body);frame+=1
            yield frame,sec*1000000+sub*1000000//unit,rh,body,head

def decode(body):
    result={'ether_type':None,'ip_pair':None,'valid_tcp':False}
    if len(body)<14:return result
    offset=14;kind=int.from_bytes(body[12:14],'big')
    while kind in (0x8100,0x88a8,0x9100):
        if len(body)<offset+4:return result
        kind=int.from_bytes(body[offset+2:offset+4],'big');offset+=4
    result['ether_type']=kind
    if kind!=0x0800 or len(body)<offset+20:return result
    ip=body[offset:];ihl=(ip[0]&15)*4
    result['ip_pair']=sorted([str(ipaddress.IPv4Address(ip[12:16])),str(ipaddress.IPv4Address(ip[16:20]))])
    total=int.from_bytes(ip[2:4],'big');frag=int.from_bytes(ip[6:8],'big')
    result.update(protocol=ip[9],ip_header_bytes=ihl,ip_total_bytes=total,fragment_bits=frag,
                  captured_after_ip_bytes=len(ip)-total)
    valid=ip[0]>>4==4 and ihl>=20 and total>=ihl and len(ip)>=total
    if valid and not frag&0x3fff and ip[9] in (6,17):
        segment=ip[ihl:total]
        if len(segment)>= (20 if ip[9]==6 else 8):
            result.update(source_port=int.from_bytes(segment[:2],'big'),destination_port=int.from_bytes(segment[2:4],'big'))
            if ip[9]==6:
                th=(segment[12]>>4)*4
                result['valid_tcp']=20<=th<=len(segment)
                result['tcp_header_bytes']=th
            else:result['udp_length']=int.from_bytes(segment[4:6],'big')
    return result

def matches(info,us,plan):
    found=[]
    for i,p in enumerate(plan):
        in_time=p['start_us'] is None or p['start_us']<=us<=p['end_us']
        if not in_time:continue
        if info['ip_pair']==p['ip_pair']:found.append(i)
        elif p['reason'].startswith('proto0_') and info['ether_type']!=0x0800:
            # Do not assume exporter protocol=0 means an actual IPv4 protocol 0 packet.
            found.append(i)
    return found

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    args=ap.parse_args();root=args.project_root.resolve()
    source=root/'data/raw/cicids2017/pcap/Monday-WorkingHours_compat.pcap'
    before=source.stat();plan=json.loads((HERE/'selection_plan.json').read_text())
    selected=set();direct=collections.Counter();recent=collections.deque(maxlen=32);last_tcp=None
    firsthash=hashlib.sha256();total=0
    print('Pass 1/2: selecting packets and verifying the complete source hash...',flush=True)
    for frame,us,rh,body,head in packets(source,firsthash):
        total=frame;info=decode(body);hits=matches(info,us,plan)
        if hits:
            selected.add(frame);selected.update(recent)
            if last_tcp is not None:selected.add(last_tcp)
            for i in hits:direct[i]+=1
            if len(selected)>LIMIT:raise ValueError('Selection exceeds 150,000 packets; stop and send this message. No output approved.')
        if info['valid_tcp']:last_tcp=frame
        recent.append(frame)
        if frame%1000000==0:print(f'  Scanned {frame:,}; selected {len(selected):,}',flush=True)
    if firsthash.hexdigest()!=EXPECTED_SHA:raise ValueError('Monday source hash differs')
    if not selected:raise ValueError('No packets selected')
    work=root/'artifacts/exporter_audit'/('v6_packet_diagnostics_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    work.mkdir(parents=True,exist_ok=False)
    pcap=work/'selected_context.pcap';mapping=work/'packet_map.jsonl';secondhash=hashlib.sha256();written=0
    print('Pass 2/2: writing selected original packets in capture order...',flush=True)
    with pcap.open('xb') as out,mapping.open('x',encoding='utf-8') as log:
        for frame,us,rh,body,head in packets(source,secondhash):
            if frame not in selected:continue
            if written==0:out.write(head)
            out.write(rh);out.write(body);written+=1
            info=decode(body)
            log.write(json.dumps({'fixture_frame':written,'source_frame':frame,'epoch_us':us,'direct_selection_ids':matches(info,us,plan),'decoded':info})+'\n')
    after=source.stat()
    if secondhash.hexdigest()!=EXPECTED_SHA or (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):
        raise ValueError('Source changed; discard this incomplete output')
    if written!=len(selected):raise ValueError('Selected packet count differs')
    report={'status':'packet_evidence_collected','source_sha256':EXPECTED_SHA,'source_packets':total,'selected_packets':written,
      'selection_plan':[{**p,'selection_id':i,'direct_packets':direct[i]} for i,p in enumerate(plan)],
      'selection_without_direct_packets':[i for i in range(len(plan)) if not direct[i]],
      'context_rule':'For each direct match include preceding 32 capture frames and preceding valid unfragmented IPv4 TCP frame.',
      'limitations':['Targeted diagnostic selection, not a representative holdout.','Protocol 0 selections also include all non-IPv4 packets within the candidate time range.','Fragments retained as original packets; no reassembly performed.','Context is limited; this fixture does not establish full exporter replay parity.'],
      'input_files_modified':False,'exporter_modified':False,'model_inference_performed':False}
    report_path=work/'packet_collection_report.json';report_path.write_text(json.dumps(report,indent=2))
    bundle=work/'v6_packet_diagnostic_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for p in [pcap,mapping,report_path]:z.write(p,p.name)
    print(f'\nPACKET EVIDENCE COLLECTION COMPLETE\nSelected packets: {written:,}\nUpload: {bundle}')
    if report['selection_without_direct_packets']:print('Selections without packets:',report['selection_without_direct_packets'])

if __name__=='__main__':
    try:main()
    except Exception as e:print(f'\nCOLLECTION STOPPED: {e}',file=sys.stderr);sys.exit(1)
