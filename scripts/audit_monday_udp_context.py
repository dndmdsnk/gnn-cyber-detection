"""Read-only, bounded-memory Monday UDP context audit. Python 3.11+.

Tests a preceding-IPv4-TCP-header hypothesis; does not emulate native parser
memory or establish historical exporter behaviour. No model inference/patches.
"""
import argparse
import hashlib
import ipaddress
import json
import struct
from collections import Counter
from datetime import datetime
from pathlib import Path

EXPECTED_SHA = 'e17f020123d1d1996ae388abf6dbf412cf05c0bb1bc70dc1c5bc9855b4dbc1f0'
START_US, END_US = 1499111214081570, 1499111334081535
ORIGINAL = {'Fwd Header Length': 104, 'Bwd Header Length': 64,
            'min_seg_size_forward': 20}
PAIR = ('192.168.10.15', 55421, '192.168.10.3', 53)
MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1000000),
         b'\xa1\xb2\xc3\xd4': ('>', 1000000),
         b'\x4d\x3c\xb2\xa1': ('<', 1000000000),
         b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}


def decode(packet):
    if len(packet) < 14:
        raise ValueError('Short Ethernet frame')
    offset, kind = 14, struct.unpack_from('!H', packet, 12)[0]
    while kind in (0x8100, 0x88a8, 0x9100):
        if len(packet) < offset + 4:
            raise ValueError('Short VLAN header')
        kind = struct.unpack_from('!H', packet, offset + 2)[0]
        offset += 4
    if kind != 0x0800:
        return None, 'non_ipv4'
    if len(packet) < offset + 20:
        raise ValueError('Short IPv4 header')
    ihl = (packet[offset] & 15) * 4
    total = struct.unpack_from('!H', packet, offset + 2)[0]
    if packet[offset] >> 4 != 4 or ihl < 20 or total < ihl or len(packet) < offset + ihl:
        raise ValueError('Invalid IPv4 header')
    a = str(ipaddress.IPv4Address(packet[offset+12:offset+16]))
    b = str(ipaddress.IPv4Address(packet[offset+16:offset+20]))
    protocol = packet[offset+9]
    if struct.unpack_from('!H', packet, offset+6)[0] & 0x3fff:
        if protocol == 17 and {a, b} == {PAIR[0], PAIR[2]}:
            raise ValueError('Selected UDP address pair contains fragments; reassembly audit needed')
        return None, 'fragmented_ipv4_skipped'
    if protocol not in (6, 17):
        return None, 'other_ipv4_protocol'
    transport = offset + ihl
    minimum = 20 if protocol == 6 else 8
    if total < ihl + minimum or len(packet) < transport + minimum:
        raise ValueError('Short TCP/UDP header')
    ap, bp = struct.unpack_from('!HH', packet, transport)
    header = (packet[transport+12] >> 4) * 4 if protocol == 6 else 8
    if header < minimum or total < ihl + header or len(packet) < transport + header:
        raise ValueError('Invalid TCP/UDP header length')
    if protocol == 17:
        udp_size = struct.unpack_from('!H', packet, transport+4)[0]
        if udp_size < 8 or udp_size > total - ihl:
            raise ValueError('Invalid UDP length')
    return {'source_ip': a, 'source_port': ap, 'destination_ip': b,
            'destination_port': bp, 'protocol': protocol,
            'transport_header_bytes': header}, 'ipv4_tcp' if protocol == 6 else 'ipv4_udp'


def aggregate(rows, previous=False):
    values = {'forward': [], 'backward': []}
    for row in rows:
        p = row['previous_ipv4_tcp'] if previous else row
        if p is None:
            return None
        values[row['direction']].append(p['transport_header_bytes'])
    if not values['forward']:
        return None
    return {'Fwd Header Length': sum(values['forward']),
            'Bwd Header Length': sum(values['backward']),
            'min_seg_size_forward': min(values['forward'])}


def scan(path):
    before = path.stat()
    digest, counts, selected, previous_tcp = hashlib.sha256(), Counter(), [], None
    with path.open('rb') as handle:
        header = handle.read(24)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise ValueError('Use classic Monday-WorkingHours_compat.pcap, not PCAPNG')
        order, resolution = MAGIC[header[:4]]
        major, minor, _, _, snaplen, link = struct.unpack(order+'HHIIII', header[4:])
        if (major, minor) != (2, 4) or (link & 0xffff) != 1:
            raise ValueError('Expected Ethernet PCAP version 2.4')
        digest.update(header)
        while True:
            record = handle.read(16)
            if not record:
                break
            if len(record) != 16:
                raise ValueError('Truncated PCAP record header')
            sec, fraction, size, wire = struct.unpack(order+'IIII', record)
            if size > min(snaplen, wire, 16*1024*1024) or fraction >= resolution:
                raise ValueError('Invalid/oversized PCAP record')
            packet = handle.read(size)
            if len(packet) != size:
                raise ValueError('Truncated PCAP record data')
            digest.update(record)
            digest.update(packet)
            counts['packets_scanned'] += 1
            frame = counts['packets_scanned']
            if frame % 1000000 == 0:
                print(f'Scanned {frame:,} packets...', flush=True)
            data, category = decode(packet)
            counts[category] += 1
            if data is None:
                continue
            data.update(source_frame=frame, epoch_ns=sec*1000000000+fraction*(1000000000//resolution))
            if data['protocol'] == 6:
                previous_tcp = data
                continue
            pair = (data['source_ip'], data['source_port'], data['destination_ip'], data['destination_port'])
            if pair not in (PAIR, (PAIR[2], PAIR[3], PAIR[0], PAIR[1])):
                continue
            data.update(direction='forward' if pair == PAIR else 'backward',
                        previous_ipv4_tcp=previous_tcp,
                        frames_since_previous_ipv4_tcp=None if previous_tcp is None else frame-previous_tcp['source_frame'],
                        selected_reference_segment=START_US*1000 <= data['epoch_ns'] <= END_US*1000)
            selected.append(data)
            if len(selected) > 10000:
                raise ValueError('Unexpectedly large endpoint selection; stopping')
    after = path.stat()
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError('Input changed during scan')
    segment = [r for r in selected if r['selected_reference_segment']]
    actual, hypothesis = aggregate(segment), aggregate(segment, previous=True)
    return {'status': 'context_inspection_complete', 'source_pcap': str(path.resolve()),
            'source_sha256': digest.hexdigest(), 'counts': dict(counts),
            'endpoint_packets': len(selected), 'reference_segment_packets': len(segment),
            'reference_segment_directions': dict(Counter(r['direction'] for r in segment)),
            'original_record': 327607, 'reference_start_epoch_us': START_US,
            'reference_end_epoch_us': END_US, 'original_csv_header_features': ORIGINAL,
            'actual_udp_header_features': actual,
            'previous_ipv4_tcp_header_hypothesis': hypothesis,
            'hypothesis_matches_reference': None if hypothesis is None else hypothesis == ORIGINAL,
            'packets': selected,
            'limitations': ['One endpoint pair and one selected original flow only.',
                           'Tracks preceding valid unfragmented IPv4 TCP header in capture order, across all hosts.',
                           'IPv6, tunnels and fragmented traffic are not used as TCP context.',
                           'This is a hypothesis test, not native parser-state reconstruction.',
                           'Even matching totals would not prove the historical cause or exporter compatibility.'],
            'model_inference_performed': False, 'exporter_modified': False,
            'preprocessing_refitted': False, 'input_modified': False,
            'full_exporter_compatibility_established': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=Path(r'D:\gnn-cyber-detection'))
    args = parser.parse_args()
    source = args.project_root / 'data/raw/cicids2017/pcap/Monday-WorkingHours_compat.pcap'
    if not source.is_file():
        raise FileNotFoundError(source)
    print('Auditing UDP packet context; reading one packet at a time.', flush=True)
    report = scan(source)
    if report['source_sha256'] != EXPECTED_SHA:
        raise ValueError('Source SHA-256 differs from the previously verified Monday compatibility PCAP')
    if (report['endpoint_packets'] != 18 or report['reference_segment_packets'] != 6 or
            report['reference_segment_directions'] != {'forward': 4, 'backward': 2}):
        raise ValueError('Selected packet counts do not match the verified UDP fixture')
    output = args.project_root / 'artifacts/exporter_audit' / ('monday_udp_context_' + datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    output.mkdir(parents=True, exist_ok=False)
    target = output / 'udp_context_report.json'
    with target.open('x', encoding='utf-8') as handle:
        json.dump(report, handle, indent=2)
    print('\nUDP CONTEXT INSPECTION COMPLETE')
    for name in ('reference_segment_packets', 'actual_udp_header_features',
                 'previous_ipv4_tcp_header_hypothesis', 'hypothesis_matches_reference'):
        print(f'{name}: {report[name]}')
    print(f'Upload this report: {target}')


if __name__ == '__main__':
    main()
