"""Build a capture-context fixture and compare native V5 outputs with references.

Preserves packet bytes/order and the preceding valid IPv4 TCP packet for every
selected UDP packet. This is a development experiment, not live deployment.
"""
import csv
import hashlib
import ipaddress
import json
import math
import struct
from collections import Counter
from pathlib import Path
from packet_audit_support import decode, MAGIC, PCAP_SHA, CSV_SHA, digest_file, CORE_FIELDS
from check_model_features import transform, EXPECTED_PREPROCESSOR_SHA256
from verify_long import ALIASES


def load_tasks(here):
    sample = json.loads((here/'fixtures/udp_sample_context_report.json').read_text())
    anchor = json.loads((here/'fixtures/udp_context_report.json').read_text())
    if sample['source_pcap_sha256'] != PCAP_SHA or sample['original_csv_sha256'] != CSV_SHA:
        raise ValueError('Unexpected development report source hashes')
    tasks = []
    for row in sample['records']:
        if row['status'] != 'hypothesis_match' or row['matching_segments'] != 1:
            raise ValueError('Expected the reviewed 24 uniquely matched development references')
        seg = row['candidate_segments'][0]
        tasks.append({'original_record': row['original_record'], 'endpoints': row['endpoints'],
                      'start_epoch_us': seg['start_epoch_us'], 'end_epoch_us': seg['end_epoch_us'],
                      'expected_core': row['core_values'],
                      'group': row['duration_group']})
    tasks.append({'original_record': 327607,
                  'endpoints': ['192.168.10.15',55421,'192.168.10.3',53],
                  'start_epoch_us': anchor['reference_start_epoch_us'],
                  'end_epoch_us': anchor['reference_end_epoch_us'],
                  'expected_core': dict(zip(CORE_FIELDS,[119999965,4,2,208,180])),
                  'group': 'previous_development_anchor'})
    if len(tasks) != 25 or len({t['original_record'] for t in tasks}) != 25:
        raise ValueError('Expected 25 distinct development reference records')
    return tasks


def read_references(path, tasks):
    if digest_file(path) != CSV_SHA:
        raise ValueError('Original Monday CSV SHA-256 differs')
    wanted = {t['original_record']: t for t in tasks}
    references = []
    with path.open(encoding='utf-8-sig', newline='') as handle:
        reader = csv.reader(handle)
        headers = [h.strip() for h in next(reader)]
        for n, values in enumerate(reader, 1):
            if n not in wanted:
                continue
            if len(values) != len(headers):
                raise ValueError(f'Malformed original record {n}')
            row = dict(zip(headers, values))
            task = wanted[n]
            pair = [row['Source IP'].strip(),int(row['Source Port']),
                    row['Destination IP'].strip(),int(row['Destination Port'])]
            if pair != task['endpoints'] or int(row['Protocol']) != 17:
                raise ValueError(f'Reference endpoints differ at {n}')
            if any(float(row[k]) != v for k,v in task['expected_core'].items()):
                raise ValueError(f'Reference core values differ at {n}')
            references.append({**task, 'fields': [
                {'column_position': i+1, 'column_name': name, 'original_value': value.strip()}
                for i,(name,value) in enumerate(zip(headers,values))]})
    if len(references) != len(tasks):
        raise ValueError('Missing selected original CSV records')
    return references


def extract_context(source, output, tasks, enforce_source=True):
    lookup, addresses = set(), set()
    for t in tasks:
        a,ap,b,bp = t['endpoints']
        a,b = ipaddress.IPv4Address(a).packed,ipaddress.IPv4Address(b).packed
        lookup.update(((a,ap,b,bp),(b,bp,a,ap)))
        addresses.update(((a,b),(b,a)))
    counts, digest = Counter(), hashlib.sha256()
    before = source.stat()
    previous, last_written = None, 0
    with source.open('rb') as handle, output.open('xb') as out:
        header = handle.read(24)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise ValueError('Expected the classic compatibility PCAP')
        order,resolution = MAGIC[header[:4]]
        major,minor,_,_,snaplen,link = struct.unpack(order+'HHIIII',header[4:])
        if (major,minor) != (2,4) or link & 0xffff != 1:
            raise ValueError('Expected Ethernet PCAP v2.4')
        digest.update(header);out.write(header)
        while True:
            rh = handle.read(16)
            if not rh:
                break
            if len(rh) != 16:
                raise ValueError('Truncated PCAP record header')
            sec,fraction,size,wire = struct.unpack(order+'IIII',rh)
            if size > min(snaplen,wire,16*1024*1024) or fraction >= resolution:
                raise ValueError('Invalid or oversized PCAP record')
            packet = handle.read(size)
            if len(packet) != size:
                raise ValueError('Truncated packet')
            digest.update(rh);digest.update(packet)
            counts['scanned_packets'] += 1
            frame = counts['scanned_packets']
            if frame % 1000000 == 0:
                print(f'Context extraction: {frame:,} packets scanned...',flush=True)
            data,category = decode(packet,addresses)
            counts[category] += 1
            if data is None:
                continue
            a,ap,b,bp,proto,hlen,payload = data
            if proto == 6:
                previous = (frame,rh,packet)
                continue
            if (a,ap,b,bp) not in lookup:
                continue
            if previous is None:
                raise ValueError('Selected UDP packet has no preceding IPv4 TCP context')
            if previous[0] > last_written:
                out.write(previous[1]);out.write(previous[2])
                counts['context_tcp_packets_written'] += 1
                last_written = previous[0]
            if frame <= last_written:
                raise ValueError('Fixture packet order would be invalid')
            out.write(rh);out.write(packet)
            last_written = frame
            counts['selected_udp_packets_written'] += 1
            if out.tell() > 64*1024*1024:
                raise ValueError('Context fixture exceeds 64 MiB; inspect scope before continuing')
    after = source.stat()
    if (before.st_size,before.st_mtime_ns) != (after.st_size,after.st_mtime_ns):
        raise ValueError('Source PCAP changed during extraction')
    source_hash = digest.hexdigest()
    if enforce_source and (source_hash != PCAP_SHA or counts['selected_udp_packets_written'] != 1329):
        raise ValueError('Source hash or 1,329 selected UDP packet count differs from prior audits')
    return {'status':'context_extraction_complete','source_sha256':source_hash,
            'fixture_sha256':digest_file(output),'counts':dict(counts),
            'packet_bytes_modified':False,'packet_order_preserved':True,
            'context_rule':'For every selected UDP packet include the preceding valid unfragmented IPv4 TCP packet, once, in capture order.',
            'scope':'All UDP packets for 25 selected endpoint pairs, plus required TCP context; not a complete traffic window.',
            'full_exporter_compatibility_established':False}


def prepare(root, work, here):
    tasks = load_tasks(here)
    original = root/'data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv'
    source = root/'data/raw/cicids2017/pcap/Monday-WorkingHours_compat.pcap'
    refs = read_references(original,tasks)
    pcap = work/'udp_with_tcp_context.pcap'
    print('Extracting a small context-preserving fixture from Monday...',flush=True)
    report = extract_context(source,pcap,tasks)
    (work/'context_references.json').write_text(json.dumps(refs,indent=2),encoding='utf-8')
    (work/'context_extraction_report.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    print('Context fixture:',report['counts']['selected_udp_packets_written'],'UDP packets; TCP context:',
          report['counts']['context_tcp_packets_written'],flush=True)
    return pcap,refs


def number_equal(a,b):
    try:
        x,y = float(a),float(b)
    except (ValueError,TypeError):
        return False
    return math.isfinite(x) and math.isfinite(y) and math.isclose(x,y,rel_tol=1e-8,abs_tol=1e-8)


def verify_context(root,work,path,references):
    parameter_path = root/'artifacts/preprocessing/numeric_preprocessor.json'
    if digest_file(parameter_path) != EXPECTED_PREPROCESSOR_SHA256:
        raise ValueError('Frozen preprocessor hash differs; do not refit')
    config = json.loads(parameter_path.read_text())
    with path.open(encoding='utf-8-sig',newline='') as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or len(reader.fieldnames)!=95 or len(set(reader.fieldnames))!=95:
            raise ValueError('Expected 95 unique native-export columns')
        rows = list(reader)
    if any(None in r or None in r.values() or r['Export Metadata Version']!='legacy_candidate_v5' for r in rows):
        raise ValueError('Malformed row or unexpected exporter profile')
    results,summary = [],Counter()
    for ref in references:
        a,ap,b,bp = ref['endpoints']
        hits = [r for r in rows if r['Src IP']==a and r['Dst IP']==b and
                int(r['Src Port'])==ap and int(r['Dst Port'])==bp and int(r['Protocol'])==17 and
                int(r['Export Flow Start Unix Us'])==ref['start_epoch_us'] and
                int(r['Export Flow Last Seen Unix Us'])==ref['end_epoch_us']]
        result = {'original_record':ref['original_record'],'group':ref['group'],
                  'matching_segments':len(hits)}
        if len(hits)!=1:
            result['status']='not_uniquely_matched';summary[result['status']]+=1
            result['available_endpoint_segments']=[{k:r[k] for k in ('Export Flow Start Unix Us','Export Flow Last Seen Unix Us','Flow Duration','Total Fwd Packet','Total Bwd packets')}
                for r in rows if r['Src IP']==a and r['Dst IP']==b and int(r['Src Port'])==ap and int(r['Dst Port'])==bp]
            results.append(result);continue
        row=hits[0]
        original={f['column_name']:f['original_value'] for f in ref['fields']}
        checks=[]
        for field in ref['fields']:
            name=field['column_name']
            if name in {'Flow ID','Timestamp','Label','Source IP','Destination IP'}:
                continue
            candidate=row[ALIASES.get(name,name)]
            checks.append({'field':name,'original_column_position':field['column_position'],
                           'original':field['original_value'],'candidate':candidate,
                           'matches':number_equal(field['original_value'],candidate)})
        core_match=all(number_equal(original[k],row[ALIASES.get(k,k)]) for k in CORE_FIELDS)
        result['core_alignment_checks_passed']=core_match
        if not core_match:
            result['status']='core_alignment_mismatch';summary[result['status']]+=1
            result['numeric_mismatches']=[c for c in checks if not c['matches']]
            results.append(result);continue
        x,y=transform(original,config),transform(row,config,True)
        differences=[{'feature':n,'original_transformed':v,'candidate_transformed':w,'absolute_difference':abs(v-w)}
            for n,v,w in zip(config['output_features'],x,y) if not math.isclose(v,w,rel_tol=1e-6,abs_tol=1e-6)]
        result.update(status='model_features_match' if not differences else 'model_feature_mismatches',
                      numeric_column_checks=len(checks),numeric_mismatches=[c for c in checks if not c['matches']],
                      header_checks=[c for c in checks if c['field'] in ('Fwd Header Length','Bwd Header Length','min_seg_size_forward')],
                      feature_count=75,exactly_equal_float32_features=sum(v==w for v,w in zip(x,y)),
                      differences_beyond_tolerance=differences,
                      maximum_absolute_difference=max(abs(v-w) for v,w in zip(x,y)))
        summary[result['status']]+=1
        print(f'UDP record {ref["original_record"]}: {len(differences)} model-feature differences beyond tolerance',flush=True)
        results.append(result)
    report={'status':'native_context_comparison_complete','profile':'legacy_candidate_v5',
            'native_csv_sha256':digest_file(path),'preprocessor_sha256':EXPECTED_PREPROCESSOR_SHA256,
            'native_csv_rows':len(rows),'reference_flows':len(references),'summary':dict(summary),'records':results,
            'rtol':1e-6,'atol':1e-6,'preprocessing_refitted':False,'model_inference_performed':False,
            'full_exporter_compatibility_established':False,
            'scope':'25 selected UDP development flows; explicit previous-IPv4-TCP-header emulation. These flows informed the candidate, so this is not independent validation. No node features, complete windows, predictions, IPv6 or fragment behaviour validated.'}
    (work/'context_feature_comparison.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
    return report
