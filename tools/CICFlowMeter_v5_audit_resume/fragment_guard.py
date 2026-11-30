"""Evidence-bound exception for unrelated fragments in one frozen Monday audit.

This validates byte coverage/duplicate consistency for endpoint classification.
It does NOT implement CICFlowMeter fragment reassembly or approve fragmented flows.
Every exception is pinned to a source frame, timestamp, packet bytes, full-PCAP
hash and unchanged selected-reference bytes. Unknown fragments stop the audit.
"""
import hashlib
import io
import json
import struct
from collections import defaultdict, Counter
from pathlib import Path
from inspect_audit_fragments import fragment_info, MAGIC
from packet_audit_support import PCAP_SHA, digest_file

REFERENCE_SHA = 'ea6dfaec34db67bcd8a0a16f9e9f4292f66aaff37dbf1cfb6a1d6cca509b2923'
FRAGMENT_SHA = 'fc6fe5052e084a49c0bd8d15832aed216b479c717d9fd26ece8e681d9a7df785'


def payload_bytes(packet, info):
    start=14; kind=struct.unpack_from('!H',packet,12)[0]
    while kind in (0x8100,0x88a8,0x9100):
        kind=struct.unpack_from('!H',packet,start+2)[0];start+=4
    start+=info['ip_header_bytes']
    return packet[start:start+info['declared_ip_payload_bytes']]


def inspect_groups(items, references):
    """Require complete, consistent UDP byte ranges with nonselected endpoints.

    IP-ID reuse cannot create a port ambiguity here: all observed first fragments
    within each key must have identical bytes; conflicting reuse is rejected.
    Distinct transmission identities/counts are deliberately not inferred.
    """
    endpoints=set()
    for r in references:
        a,ap,b,bp=r['endpoints'];p=int(r['protocol'])
        endpoints.update(((a,int(ap),b,int(bp),p),(b,int(bp),a,int(ap),p)))
    groups=defaultdict(list)
    for info,payload in items:
        if info['protocol']!=17 or info['ip_packet_truncated'] or len(payload)!=info['declared_ip_payload_bytes']:
            raise ValueError('Unsupported protocol or truncated fragment evidence')
        groups[(info['source_ip'],info['destination_ip'],info['protocol'],info['ip_identification'])].append((info,payload))
    results=[]
    for (src,dst,proto,ident),members in sorted(groups.items()):
        times=[i['epoch_ns'] for i,_ in members]
        if max(times)-min(times)>1000000:
            raise ValueError('Fragment key spans over 1 ms: needs separate IP-ID reuse review')
        pieces={}
        counts=Counter()
        for info,payload in members:
            offset=info['fragment_offset_bytes'];more=info['more_fragments']
            if not payload or (more and len(payload)%8):raise ValueError('Invalid fragment extent')
            value=(more,payload)
            if offset in pieces and pieces[offset]!=value:
                raise ValueError('Conflicting fragment bytes or terminal marker at the same offset')
            pieces[offset]=value;counts[offset]+=1
        if 0 not in pieces:raise ValueError('Missing first fragment; ports unknown')
        terminals=[offset for offset,(more,_) in pieces.items() if not more]
        if len(terminals)!=1:raise ValueError('Missing/ambiguous terminal fragment')
        expected=0;body=bytearray()
        for offset,(more,payload) in sorted(pieces.items()):
            if offset!=expected:raise ValueError('Fragment gap or non-identical overlap')
            if offset!=max(pieces) and not more:raise ValueError('Terminal before final extent')
            body.extend(payload);expected+=len(payload)
        if len(body)<8 or len(body)>65515:raise ValueError('Invalid UDP datagram size')
        sport,dport,udp_length=struct.unpack_from('!HHH',body)
        if udp_length!=len(body):raise ValueError('UDP length does not match complete fragment coverage')
        if (src,sport,dst,dport,proto) in endpoints:
            raise ValueError('Fragment evidence contains a selected endpoint: separate exporter reassembly audit required')
        results.append({'source_ip':src,'destination_ip':dst,'protocol':proto,'ip_identification':ident,
                        'source_port':sport,'destination_port':dport,'packet_count':len(members),
                        'unique_fragment_ranges':len(pieces),'duplicate_range_observations':len(members)-len(pieces),
                        'covered_udp_bytes':len(body),'span_ns':max(times)-min(times),
                        'selected_endpoint':False,'complete_consistent_byte_coverage':True})
    return results


class FragmentGuard:
    def __init__(self, expected, summary):
        self.expected=expected;self.seen=set();self.summary=summary

    def consume_if_fragment(self, frame, record_header, packet):
        # The reviewed evidence is Ethernet/IPv4; parser also supports VLAN tags.
        info=fragment_info(packet)
        if info is None:
            if frame in self.expected:raise ValueError('Expected fragment missing at reviewed source frame')
            return False
        actual=hashlib.sha256(record_header+packet).hexdigest()
        if self.expected.get(frame)!=actual:
            raise ValueError(f'Unreviewed or changed fragment at frame {frame}; audit stopped')
        if frame in self.seen:raise ValueError('Source frame processed twice')
        self.seen.add(frame)
        return True

    def finish(self):
        if self.seen!=set(self.expected):raise ValueError('Not all reviewed fragment records were encountered')
        return {**self.summary,'all_reviewed_source_records_verified':True,
                'verified_fragment_records':len(self.seen)}


def load_guard(evidence, reference_bytes):
    if hashlib.sha256(reference_bytes).hexdigest()!=REFERENCE_SHA:
        raise ValueError('Stopped audit reference bytes differ; do not select a new sample')
    references=json.loads(reference_bytes)
    if len(references)!=48:raise ValueError('Expected all 48 original audit references')
    report=json.loads((evidence/'fragment_report.json').read_text(encoding='utf-8'))
    capture=evidence/'monday_ipv4_fragments.pcap'
    if digest_file(capture)!=FRAGMENT_SHA:raise ValueError('Fragment evidence PCAP hash differs')
    if report['source_pcap_sha256']!=PCAP_SHA or report['selected_references_sha256']!=REFERENCE_SHA:
        raise ValueError('Fragment report provenance differs')
    records=report['fragment_packets']
    if len(records)!=520:raise ValueError('Expected all 520 fragment records')
    expected={};items=[]
    with capture.open('rb') as h:
        header=h.read(24);order,res=MAGIC[header[:4]]
        if struct.unpack(order+'HHIIII',header[4:])[:2]!=(2,4):raise ValueError('Invalid evidence PCAP')
        for record in records:
            rh=h.read(16)
            if len(rh)!=16:raise ValueError('Short evidence PCAP')
            sec,frac,size,wire=struct.unpack(order+'IIII',rh)
            if size>min(wire,16*1024*1024) or frac>=res:raise ValueError('Invalid evidence record')
            packet=h.read(size)
            if len(packet)!=size:raise ValueError('Short evidence packet')
            info=fragment_info(packet)
            if info is None or any(record.get(k)!=v for k,v in info.items()):
                raise ValueError('Fragment report differs from actual packet bytes')
            epoch=sec*1000000000+frac*(1000000000//res)
            if epoch!=record['epoch_ns']:raise ValueError('Fragment report timestamp differs')
            frame=record['source_frame']
            if not isinstance(frame,int) or frame<=0 or (expected and frame<=max(expected)):
                raise ValueError('Invalid/reordered fragment source frames')
            expected[frame]=hashlib.sha256(rh+packet).hexdigest()
            items.append(({**info,'epoch_ns':epoch},payload_bytes(packet,info)))
        if h.read(1):raise ValueError('Unreported fragment evidence records')
    groups=inspect_groups(items,references)
    summary={'status':'reviewed_unrelated_fragments','fragment_packets':len(records),
             'fragment_key_groups':len(groups),'groups':groups,'selected_endpoint_groups':0,
             'source_pcap_sha256':PCAP_SHA,'fragment_pcap_sha256':FRAGMENT_SHA,
             'selected_references_sha256':REFERENCE_SHA,
             'scope':'Only byte-identical reviewed unrelated UDP fragments may be omitted from this selected-endpoint fixture.',
             'limitation':'No claim about datagram transmission multiplicity, exporter reassembly, fragmented-flow compatibility, or complete-window compatibility.'}
    return FragmentGuard(expected,summary)
