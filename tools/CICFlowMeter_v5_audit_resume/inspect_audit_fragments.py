"""Read-only diagnosis of the frozen V5 audit's address-level fragment stop.

Uses the SAME selected_references.json. No exporter/model changes, no new sample,
no packet reassembly, and no claim that matching an IP ID proves a datagram.
Python 3.11+; standard library only; reads classic Ethernet PCAP one packet at a time.
"""
import argparse
import hashlib
import ipaddress
import json
import struct
import zipfile
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

EXPECTED_PCAP_SHA = 'e17f020123d1d1996ae388abf6dbf412cf05c0bb1bc70dc1c5bc9855b4dbc1f0'
MAGIC = {b'\xd4\xc3\xb2\xa1':('<',1000000), b'\xa1\xb2\xc3\xd4':('>',1000000),
         b'\x4d\x3c\xb2\xa1':('<',1000000000), b'\xa1\xb2\x3c\x4d':('>',1000000000)}


def fragment_info(packet):
    if len(packet)<14:raise ValueError('Short Ethernet frame')
    start,kind=14,struct.unpack_from('!H',packet,12)[0]
    while kind in (0x8100,0x88a8,0x9100):
        if len(packet)<start+4:raise ValueError('Short VLAN header')
        kind=struct.unpack_from('!H',packet,start+2)[0];start+=4
    if kind!=0x0800:return None
    if len(packet)<start+20:raise ValueError('Short IPv4 header')
    ihl=(packet[start]&15)*4
    total=struct.unpack_from('!H',packet,start+2)[0]
    if packet[start]>>4!=4 or ihl<20 or total<ihl or len(packet)<start+ihl:
        raise ValueError('Invalid IPv4 header')
    bits=struct.unpack_from('!H',packet,start+6)[0]
    offset=(bits&0x1fff)*8;more=bool(bits&0x2000)
    if not offset and not more:return None
    proto=packet[start+9]
    payload=packet[start+ihl:min(start+total,len(packet))]
    ports=list(struct.unpack_from('!HH',payload)) if offset==0 and proto in (6,17) and len(payload)>=4 else None
    return {'source_ip':str(ipaddress.IPv4Address(packet[start+12:start+16])),
            'destination_ip':str(ipaddress.IPv4Address(packet[start+16:start+20])),
            'protocol':proto,'ip_identification':struct.unpack_from('!H',packet,start+4)[0],
            'fragment_offset_bytes':offset,'more_fragments':more,
            'ip_header_bytes':ihl,'declared_ip_payload_bytes':total-ihl,
            'captured_ip_payload_bytes':len(payload),'ip_packet_truncated':len(packet)<start+total,
            'first_fragment_ports':ports,'captured_payload_sha256':hashlib.sha256(payload).hexdigest()}


def scan(source,fragment_pcap,references,enforce_hash=True):
    address_refs=defaultdict(set);protocol_refs=defaultdict(set);endpoint_refs=defaultdict(set)
    for r in references:
        a,ap,b,bp=r['endpoints'];proto=int(r['protocol']);n=int(r['original_record'])
        for x,xp,y,yp in ((a,ap,b,bp),(b,bp,a,ap)):
            address_refs[(x,y)].add(n);protocol_refs[(x,y,proto)].add(n)
            endpoint_refs[(x,int(xp),y,int(yp),proto)].add(n)
    before=source.stat();digest=hashlib.sha256();counts=Counter();records=[]
    with source.open('rb') as handle,fragment_pcap.open('xb') as out:
        header=handle.read(24)
        if len(header)!=24 or header[:4] not in MAGIC:raise ValueError('Use classic compatibility PCAP, not PCAPNG')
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
            if len(packet)!=size:raise ValueError('Truncated PCAP packet')
            digest.update(rh);digest.update(packet);counts['scanned_packets']+=1
            frame=counts['scanned_packets']
            if frame%1000000==0:print(f'Fragment inspection: {frame:,} packets scanned...',flush=True)
            data=fragment_info(packet)
            if data is None:continue
            a,b,proto=data['source_ip'],data['destination_ip'],data['protocol']
            ports=data['first_fragment_ports']
            same_address=sorted(address_refs[(a,b)])
            same_protocol=sorted(protocol_refs[(a,b,proto)])
            exact=sorted(endpoint_refs[(a,ports[0],b,ports[1],proto)]) if ports is not None else None
            data.update(source_frame=frame,epoch_ns=sec*1000000000+fraction*(1000000000//resolution),
                        selected_records_same_addresses=same_address,
                        selected_records_same_addresses_and_protocol=same_protocol,
                        first_fragment_selected_endpoint_matches=exact,
                        triggers_original_broad_guard=bool(same_address) and proto in (6,17))
            records.append(data);counts['fragment_packets']+=1
            counts['first_fragments' if data['fragment_offset_bytes']==0 else 'nonfirst_fragments']+=1
            counts['broad_guard_trigger_packets']+=int(data['triggers_original_broad_guard'])
            out.write(rh);out.write(packet)
            if len(records)>10000 or out.tell()>64*1024*1024:
                raise ValueError('Unexpectedly large fragment selection; stopping before further processing')
    after=source.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('Source changed during inspection')
    if enforce_hash and digest.hexdigest()!=EXPECTED_PCAP_SHA:raise ValueError('Full source PCAP hash differs')
    groups=defaultdict(list)
    for r in records:groups[(r['source_ip'],r['destination_ip'],r['protocol'],r['ip_identification'])].append(r)
    group_reports=[]
    for (a,b,proto,ident),items in sorted(groups.items()):
        first=[r for r in items if r['fragment_offset_bytes']==0]
        ports=sorted({tuple(r['first_fragment_ports']) for r in first if r['first_fragment_ports'] is not None})
        matched=sorted({n for r in first for n in (r['first_fragment_selected_endpoint_matches'] or [])})
        group_reports.append({'source_ip':a,'destination_ip':b,'protocol':proto,'ip_identification':ident,
            'packet_count':len(items),'source_frames':[r['source_frame'] for r in items],
            'first_epoch_ns':min(r['epoch_ns'] for r in items),'last_epoch_ns':max(r['epoch_ns'] for r in items),
            'observed_first_fragment_port_pairs':[list(p) for p in ports],
            'selected_endpoint_matches_from_first_fragments':matched,
            'first_fragment_packets':len(first),'terminal_fragment_packets':sum(not r['more_fragments'] for r in items),
            'triggers_original_broad_guard':any(r['triggers_original_broad_guard'] for r in items),
            'classification':('selected_endpoint_first_fragment_observed' if matched else
                              'first_fragments_show_other_ports' if ports else 'first_fragment_ports_unavailable'),
            'datagram_identity_confirmed':False})
    first_trigger=next((r for r in records if r['triggers_original_broad_guard']),None)
    return {'status':'fragment_inspection_complete','source_pcap_sha256':digest.hexdigest(),
            'selected_reference_count':len(references),'counts':dict(counts),
            'first_broad_guard_trigger':first_trigger,'groups':group_reports,'fragment_packets':records,
            'input_modified':False,'exporter_modified':False,'model_inference_performed':False,
            'sample_reselected':False,'packet_reassembly_performed':False,
            'full_exporter_compatibility_established':False,
            'limitations':['Original guard used IP address pairs, not ports, and may be overbroad.',
                           'Nonfirst fragments do not expose TCP/UDP ports directly.',
                           'Groups use source/destination/protocol/IP ID only; ID reuse, completeness and overlap are not resolved.',
                           'A group containing first fragments with other ports is evidence to inspect, not automatic approval to discard it.']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
    parser.add_argument('--audit-dir',type=Path,required=True)
    args=parser.parse_args();root=args.project_root.resolve()
    audit=args.audit_dir if args.audit_dir.is_absolute() else root/args.audit_dir
    reference_path=audit/'selected_references.json'
    raw=reference_path.read_bytes();references=json.loads(raw)
    if len(references)!=48 or len({r['original_record'] for r in references})!=48:
        raise ValueError('Expected the same 48 distinct references from the stopped audit')
    if Counter(int(r['protocol']) for r in references)!=Counter({6:24,17:24}):
        raise ValueError('Expected the original TCP24/UDP24 selection')
    output=root/'artifacts/exporter_audit'/('fragment_inspection_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    output.mkdir(parents=True,exist_ok=False)
    fragments=output/'monday_ipv4_fragments.pcap'
    print('Inspecting fragments with the original 48 references; no new sample...',flush=True)
    report=scan(root/'data/raw/cicids2017/pcap/Monday-WorkingHours_compat.pcap',fragments,references)
    report['selected_references_sha256']=hashlib.sha256(raw).hexdigest()
    report['stopped_audit_directory']=str(audit)
    with fragments.open('rb') as f:report['fragment_pcap_sha256']=hashlib.file_digest(f,'sha256').hexdigest()
    (output/'fragment_report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    (output/'selected_references.json').write_bytes(raw)
    bundle=output/'fragment_inspection_results.zip'
    with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
        for p in (output/'fragment_report.json',output/'selected_references.json',fragments):z.write(p,p.name)
    print('\nFRAGMENT INSPECTION COMPLETE')
    print(json.dumps(report['counts'],indent=2))
    trigger=report['first_broad_guard_trigger']
    if trigger:
        print('First guard trigger:',trigger['source_frame'],trigger['source_ip'],'->',trigger['destination_ip'])
        print('First-fragment ports:',trigger['first_fragment_ports'])
        print('Selected endpoint matches:',trigger['first_fragment_selected_endpoint_matches'])
    print(f'Upload this ZIP: {bundle}')


if __name__=='__main__':
    try:main()
    except Exception as e:
        print(f'\nINSPECTION STOPPED: {e}',file=__import__('sys').stderr)
        raise SystemExit(1)
