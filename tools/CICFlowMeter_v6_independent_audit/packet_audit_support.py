"""Read-only development audit of 24 additional Monday UDP reference flows.

Python 3.11+, standard library only. Never changes exporter/model/input files.
Selection uses duration, endpoints and a fixed record hash, not header values.
Matching uses endpoints, exact duration, packet counts and UDP payload totals;
ambiguous/unmatched references are reported, never forced to match.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import struct
from collections import Counter
from datetime import datetime
from decimal import Decimal, InvalidOperation
from pathlib import Path

PCAP_SHA = 'e17f020123d1d1996ae388abf6dbf412cf05c0bb1bc70dc1c5bc9855b4dbc1f0'
CSV_SHA = '96f26aea87d513073769b48ce204c2921791149e1c6225f7db65a3fed7973820'
TIMEOUT = 120000000
HEADER_FIELDS = ['Fwd Header Length', 'Bwd Header Length', 'min_seg_size_forward']
CORE_FIELDS = ['Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
               'Total Length of Fwd Packets', 'Total Length of Bwd Packets']
MAGIC = {b'\xd4\xc3\xb2\xa1': ('<', 1000000), b'\xa1\xb2\xc3\xd4': ('>', 1000000),
         b'\x4d\x3c\xb2\xa1': ('<', 1000000000), b'\xa1\xb2\x3c\x4d': ('>', 1000000000)}
BINS = ['under_1_second', '1_to_under_60_seconds', '60_to_120_seconds']


def digest_file(path):
    with path.open('rb') as handle:
        return hashlib.file_digest(handle, 'sha256').hexdigest()


def endpoint_key(pair):
    return tuple(sorted(((pair[0], pair[1]), (pair[2], pair[3]))))


def integer(value):
    number = Decimal(value.strip())
    if not number.is_finite() or number != number.to_integral_value():
        raise ValueError('Expected a finite integer')
    return int(number)


def select_references(path):
    if digest_file(path) != CSV_SHA:
        raise ValueError('Original Monday CSV SHA-256 differs from the verified reference')
    pools = {b: {} for b in BINS}
    counts = Counter()
    known_pair = endpoint_key(('192.168.10.15', 55421, '192.168.10.3', 53))
    with path.open(encoding='utf-8-sig', newline='') as handle:
        reader = csv.reader(handle)
        headers = [h.strip() for h in next(reader)]
        indexes = {}
        for i, name in enumerate(headers):
            indexes.setdefault(name, []).append(i)
        required = ['Source IP', 'Source Port', 'Destination IP', 'Destination Port',
                    'Protocol', 'Timestamp'] + CORE_FIELDS + HEADER_FIELDS
        for name in required:
            if name not in indexes:
                raise ValueError(f'Missing original column: {name}')
            if len(indexes[name]) != 1 and name != 'Fwd Header Length':
                raise ValueError(f'Ambiguous original column: {name}')
        for record, row in enumerate(reader, 1):
            counts['original_records'] += 1
            if len(row) != len(headers):
                raise ValueError(f'Malformed original CSV record {record}')
            get = lambda name: row[indexes[name][0]].strip()
            if get('Protocol') != '17':
                continue
            counts['udp_records'] += 1
            try:
                core = [integer(get(k)) for k in CORE_FIELDS]
                pair = (str(ipaddress.IPv4Address(get('Source IP'))), integer(get('Source Port')),
                        str(ipaddress.IPv4Address(get('Destination IP'))), integer(get('Destination Port')))
            except (ValueError, InvalidOperation):
                counts['invalid_core_or_endpoint'] += 1
                continue
            key = endpoint_key(pair)
            if not (0 <= core[0] <= TIMEOUT and core[1] > 0 and core[2] >= 0 and
                    core[1]+core[2] > 1 and core[3] >= 0 and core[4] >= 0 and
                    0 <= pair[1] <= 65535 and 0 <= pair[3] <= 65535 and pair[0] != pair[2]):
                counts['ineligible_core_or_endpoint'] += 1
                continue
            if key == known_pair:
                counts['previously_audited_endpoint_excluded'] += 1
                continue
            bucket = BINS[0] if core[0] < 1000000 else BINS[1] if core[0] < 60000000 else BINS[2]
            counts['eligible_'+bucket] += 1
            rank = hashlib.sha256(f'monday-udp-context-v1:{record}'.encode()).hexdigest()
            pool = pools[bucket]
            if key in pool and pool[key]['selection_hash'] <= rank:
                continue
            if key not in pool and len(pool) >= 32 and rank >= max(r['selection_hash'] for r in pool.values()):
                continue
            # Header values are recorded only after eligibility/rank decisions.
            original_headers = {name: [row[i].strip() for i in indexes[name]] for name in HEADER_FIELDS}
            pool[key] = {'original_record': record, 'duration_group': bucket,
                         'selection_hash': rank, 'endpoints': list(pair),
                         'original_timestamp_unmodified': get('Timestamp'),
                         'core_values': dict(zip(CORE_FIELDS, core)),
                         'header_values_by_duplicate_position': original_headers}
            if len(pool) > 32:
                del pool[max(pool, key=lambda k: pool[k]['selection_hash'])]
    selected, used = [], set()
    for bucket in BINS:
        chosen = 0
        for reference in sorted(pools[bucket].values(), key=lambda r: r['selection_hash']):
            key = endpoint_key(reference['endpoints'])
            if key in used:
                continue
            selected.append(reference); used.add(key); chosen += 1
            if chosen == 8:
                break
        if chosen != 8:
            raise ValueError(f'Could not select eight distinct endpoint pairs for {bucket}')
    return selected, dict(counts)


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
            raise ValueError('Selected address pair includes fragments; separate reassembly audit needed')
        return None, 'fragmented_ipv4_skipped'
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


class Segment:
    def __init__(self, pair, epoch_us, frame, first_direction):
        self.pair, self.start, self.end = pair, epoch_us, epoch_us
        self.first_frame, self.last_frame = frame, frame
        self.counts, self.payload = [0, 0], [0, 0]
        self.actual, self.hypothesis = [0, 0], [0, 0]
        # Mirrors the reviewed candidate's default minimum on backward-first timeout segments.
        self.min_actual = self.min_hypothesis = None if first_direction == 0 else 0
        self.unknown_context = 0
        self.evidence = []

    def add(self, packet_pair, epoch_us, frame, payload, header, previous):
        if epoch_us < self.end:
            raise ValueError('Selected endpoint timestamps decrease; segmentation needs separate review')
        d = 0 if packet_pair == self.pair else 1
        self.end, self.last_frame = epoch_us, frame
        self.counts[d] += 1; self.payload[d] += payload; self.actual[d] += header
        if d == 0:
            self.min_actual = header if self.min_actual is None else min(self.min_actual, header)
        if previous is None:
            self.unknown_context += 1
        else:
            value = previous['header_bytes']
            self.hypothesis[d] += value
            if d == 0:
                self.min_hypothesis = value if self.min_hypothesis is None else min(self.min_hypothesis, value)
        if len(self.evidence) < 16:
            self.evidence.append({'source_frame': frame, 'epoch_us': epoch_us,
                                  'direction': 'forward' if d == 0 else 'backward',
                                  'udp_header_bytes': header, 'previous_ipv4_tcp': previous})

    def signature(self):
        return tuple(self.pair)+(self.end-self.start, *self.counts, *self.payload)

    def result(self):
        return {'start_epoch_us': self.start, 'end_epoch_us': self.end,
                'first_source_frame': self.first_frame, 'last_source_frame': self.last_frame,
                'actual_udp_header_features': dict(zip(HEADER_FIELDS, [*self.actual, self.min_actual])),
                'previous_ipv4_tcp_header_hypothesis': None if self.unknown_context else
                    dict(zip(HEADER_FIELDS, [*self.hypothesis, self.min_hypothesis])),
                'packets_without_preceding_tcp_context': self.unknown_context,
                'first_16_packet_contexts': self.evidence,
                'packet_contexts_omitted': max(0, sum(self.counts)-len(self.evidence))}


def scan(path, references):
    initial = path.stat()
    lookup, selected_addresses, signatures = {}, set(), {}
    matches = {r['original_record']: [] for r in references}
    match_counts = Counter()
    for r in references:
        a, ap, b, bp = r['endpoints']
        pair = (ipaddress.IPv4Address(a).packed, ap, ipaddress.IPv4Address(b).packed, bp)
        reverse = (pair[2], bp, pair[0], ap)
        lookup[pair] = lookup[reverse] = r['original_record']
        selected_addresses.update(((pair[0], pair[2]), (pair[2], pair[0])))
        sig = pair+tuple(r['core_values'][k] for k in CORE_FIELDS)
        signatures[sig] = r['original_record']
    active, previous = {}, None
    counts, digest = Counter(), hashlib.sha256()

    def finish(segment):
        counts['selected_endpoint_segments'] += 1
        number = signatures.get(segment.signature())
        if number is not None:
            match_counts[number] += 1
            if len(matches[number]) < 3:
                matches[number].append(segment.result())

    with path.open('rb') as handle:
        header = handle.read(24)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise ValueError('Use the classic compatibility PCAP, not PCAPNG')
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
                raise ValueError('Truncated PCAP packet')
            digest.update(record); digest.update(packet)
            counts['packets_scanned'] += 1
            frame = counts['packets_scanned']
            if frame % 1000000 == 0:
                print(f'Scanned {frame:,} packets...', flush=True)
            data, category = decode(packet, selected_addresses)
            counts[category] += 1
            if data is None:
                continue
            epoch_us = sec*1000000 + fraction*1000000//resolution
            a, ap, b, bp, protocol, hlen, payload = data
            if protocol == 6:
                previous = {'source_frame': frame, 'epoch_us': epoch_us, 'header_bytes': hlen}
                continue
            pair = (a, ap, b, bp)
            number = lookup.get(pair)
            if number is None:
                continue
            counts['selected_endpoint_packets'] += 1
            segment = active.get(number)
            if segment is None:
                segment = Segment(pair, epoch_us, frame, 0)
            elif epoch_us-segment.start > TIMEOUT:
                finish(segment)
                segment = Segment(segment.pair, epoch_us, frame, 0 if pair == segment.pair else 1)
            segment.add(pair, epoch_us, frame, payload, hlen, previous)
            active[number] = segment
    for segment in active.values():
        finish(segment)
    final = path.stat()
    if (initial.st_size, initial.st_mtime_ns) != (final.st_size, final.st_mtime_ns):
        raise ValueError('PCAP changed while being read')
    return digest.hexdigest(), dict(counts), matches, match_counts


def compare(references, matches, match_counts):
    results, summary = [], Counter()
    for reference in references:
        number = reference['original_record']
        count = match_counts[number]
        result = {**reference, 'matching_segments': count, 'candidate_segments': matches[number]}
        if count != 1:
            result['status'] = 'unmatched' if count == 0 else 'ambiguous'
        else:
            segment = matches[number][0]
            hypothesis = segment['previous_ipv4_tcp_header_hypothesis']
            checks = []
            for field in HEADER_FIELDS:
                for position, value in enumerate(reference['header_values_by_duplicate_position'][field], 1):
                    try:
                        original = integer(value)
                    except (ValueError, InvalidOperation):
                        original = None
                    checks.append({'field': field, 'duplicate_occurrence': position,
                                   'original_string': value,
                                   'actual_udp_value': segment['actual_udp_header_features'][field],
                                   'hypothesis_value': None if hypothesis is None else hypothesis[field],
                                   'matches_hypothesis': original is not None and hypothesis is not None and original == hypothesis[field]})
            result['header_checks'] = checks
            result['status'] = ('unknown_tcp_context' if hypothesis is None else
                                'hypothesis_match' if all(c['matches_hypothesis'] for c in checks) else 'hypothesis_mismatch')
        summary[result['status']] += 1
        results.append(result)
    return results, dict(summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=Path(r'D:\gnn-cyber-detection'))
    args = parser.parse_args()
    source = args.project_root/'data/raw/cicids2017/pcap/Monday-WorkingHours_compat.pcap'
    original = args.project_root/'data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv'
    print('Selecting 24 additional UDP references independently of header values...', flush=True)
    references, selection_counts = select_references(original)
    print('Reading the capture one packet at a time...', flush=True)
    digest, counts, matches, match_counts = scan(source, references)
    if digest != PCAP_SHA:
        raise ValueError('PCAP SHA-256 differs from the verified Monday capture')
    results, summary = compare(references, matches, match_counts)
    report = {'status': 'audit_complete', 'source_pcap_sha256': digest,
              'original_csv_sha256': CSV_SHA, 'selection_counts': selection_counts,
              'selection_rule': 'Fixed SHA-256 record ranking; eight distinct endpoint pairs per duration group; excludes the previously audited UDP pair; header values not used for selection.',
              'selection_is_statistically_representative': False,
              'reference_count': len(references), 'counts': counts, 'summary': summary,
              'matching_rule': 'Exact directed endpoints, duration in microseconds, forward/backward packet counts and UDP payload totals. Header values and timestamps are not used for matching; only unique matches assessed.',
              'segmentation_assumption': 'Reviewed candidate rule: split only when next packet exceeds 120 seconds since flow start; preserve original endpoint direction after timeout.',
              'records': results,
              'limitations': ['Selected Monday development references only; not a full compatibility approval.',
                             'Uses a Python hypothesis simulator, not historical native-parser state.',
                             'Only valid unfragmented IPv4 TCP packets supply preceding context; IPv6/tunnels are not reconstructed.',
                             'Unmatched/ambiguous references require separate review and are not counted as successful matches.',
                             'Three header features only; no other features, graphs, or predictions validated.'],
              'exporter_modified': False, 'preprocessing_refitted': False,
              'model_inference_performed': False, 'full_exporter_compatibility_established': False}
    out = args.project_root/'artifacts/exporter_audit'/('monday_udp_sample_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    out.mkdir(parents=True, exist_ok=False)
    target = out/'udp_sample_context_report.json'
    with target.open('x', encoding='utf-8') as handle:
        json.dump(report, handle, indent=2)
    print('\nUDP SAMPLE CONTEXT AUDIT COMPLETE')
    print(json.dumps(summary, indent=2))
    print(f'Upload this report: {target}')


if __name__ == '__main__':
    main()
