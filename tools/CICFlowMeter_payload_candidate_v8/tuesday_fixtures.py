"""Extract bounded development fixtures; preserve bytes and timestamp record headers."""
import csv,json,struct,time,hashlib
from collections import Counter
from pathlib import Path
from payload_probe import FIXTURES,decode

def extract(path,out,fixtures=FIXTURES):
    if not path.is_file():raise FileNotFoundError(path)
    before=path.stat();out.mkdir(parents=True,exist_ok=False)
    lookup={};selected={str(x['original_record']):[] for x in fixtures}
    for x in fixtures:
        k=tuple(x['key']);rev=(k[0],k[3],k[4],k[1],k[2])
        for key,d in [(k,'fwd'),(rev,'bwd')]:lookup.setdefault(key,[]).append((x,d))
    pairs={(k[0],k[1],k[3]) for k in lookup};fragments=0
    previous_tcp=None;contexts={};counts={str(x['original_record']):Counter() for x in fixtures}
    n=0;last=time.monotonic()
    print('Extracting nine small Tuesday fixtures in one streaming pass...',flush=True)
    with path.open('rb') as h:
        gh=h.read(24);formats={b'\xd4\xc3\xb2\xa1':('<',False),b'\xa1\xb2\xc3\xd4':('>',False),b'\x4d\x3c\xb2\xa1':('<',True),b'\xa1\xb2\x3c\x4d':('>',True)}
        if len(gh)!=24 or gh[:4] not in formats:raise ValueError('Expected classic PCAP')
        order,nano=formats[gh[:4]]
        if struct.unpack(order+'I',gh[20:24])[0]&0xffff!=1:raise ValueError('Expected Ethernet')
        while True:
            rh=h.read(16)
            if not rh:break
            if len(rh)!=16:raise ValueError('Incomplete PCAP header')
            sec,frac,cap,wire=struct.unpack(order+'IIII',rh)
            if cap>16*1024*1024:raise ValueError('Oversize record')
            b=h.read(cap)
            if len(b)!=cap:raise ValueError('Incomplete packet')
            n+=1;ts=sec*1000000+(frac//1000 if nano else frac);p=decode(b)
            if p and 'fragment_pair' in p:
                if p['fragment_pair'] in pairs:fragments+=1
            elif p:
                for x,d in lookup.get(p['key'],[]):
                    if x['start_us']<=ts<=x['end_us']:
                        key=str(x['original_record'])
                        if p['ip_truncated']:raise ValueError('Truncated selected packet')
                        if p['key'][0]==17 and key not in contexts:
                            if previous_tcp is None:raise ValueError('Missing preceding TCP context')
                            contexts[key]=previous_tcp
                        selected[key].append((n,rh,b));counts[key][d]+=1
                        if len(selected[key])>10000:raise ValueError('Unexpected selected fixture size')
                if p['key'][0]==6 and not p['ip_truncated']:previous_tcp=(n,rh,b)
            now=time.monotonic()
            if now-last>=5:
                print(f'Tuesday read {h.tell()/before.st_size:.1%}; {n:,} packets',flush=True);last=now
    after=path.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError('Capture changed')
    if fragments:raise ValueError('Selected address pair includes fragments; do not use fixtures')
    outputs=[];rows=[]
    for x in fixtures:
        key=str(x['original_record']);c=counts[key]
        if any(c[d]!=x[d+'_packets'] for d in ('fwd','bwd')):raise ValueError(f'Unexpected selected packet counts for {key}: {c}')
        records=selected[key]+([contexts[key]] if key in contexts else [])
        records=sorted({r[0]:r for r in records}.values())
        dest=out/('tuesday_'+key+'.pcap')
        with dest.open('xb') as w:
            w.write(gh)
            for _,rh,b in records:w.write(rh);w.write(b)
        rows.append({'original_record':x['original_record'],'packets':dict(c),'context_frame':contexts[key][0] if key in contexts else None,
                     'selected_frames':[r[0] for r in selected[key]],'pcap_sha256':hashlib.sha256(dest.read_bytes()).hexdigest()})
        outputs.append((x,dest))
    (out/'extraction_report.json').write_text(json.dumps({'packets_scanned':n,'fixtures':rows,'capture_size':before.st_size,
        'capture_sha256_recomputed':False,'input_modified':False,'scope':'Exact export bounds; preceding IPv4 TCP packet included for UDP header context. Bounded development fixtures, not full endpoint or window replay.'},indent=2),encoding='utf-8')
    return outputs

def compare_tuesday(path,x):
    def i(v):
        from decimal import Decimal
        d=Decimal(v)
        if not d.is_finite() or d!=d.to_integral_value():raise ValueError('Nonintegral core value')
        return int(d)
    hits=[]
    with path.open(encoding='utf-8-sig',newline='') as h:
        reader=csv.DictReader(h)
        if not reader.fieldnames or len(reader.fieldnames)!=95 or len(set(reader.fieldnames))!=95:raise ValueError('Unexpected exporter schema')
        for r in reader:
            if None in r or None in r.values() or r['Export Metadata Version']!='payload_candidate_v8':raise ValueError('Invalid candidate row/profile')
            k=[i(r['Protocol']),r['Src IP'],i(r['Src Port']),r['Dst IP'],i(r['Dst Port'])]
            if k!=x['key']:continue
            hits.append({'start_us':i(r['Export Flow Start Unix Us']),'end_us':i(r['Export Flow Last Seen Unix Us']),
                'duration':i(r['Flow Duration']),'fwd_packets':i(r['Total Fwd Packet']),'bwd_packets':i(r['Total Bwd packets']),
                'fwd_bytes':i(r['Total Length of Fwd Packet']),'bwd_bytes':i(r['Total Length of Bwd Packet'])})
    expected={'start_us':x['start_us'],'end_us':x['end_us'],'duration':x['end_us']-x['start_us'],
        'fwd_packets':x['fwd_packets'],'bwd_packets':x['bwd_packets'],
        'fwd_bytes':x['original_fwd_bytes'],'bwd_bytes':x['original_bwd_bytes']}
    return {'original_record':x['original_record'],'expected':expected,'candidate_segments':hits,
        'passed':len(hits)==1 and hits[0]==expected,'full_feature_parity_tested':False}
