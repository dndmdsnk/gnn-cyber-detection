"""Streaming read-only classic Ethernet PCAP length check for selected Tuesday examples."""
import argparse,csv,hashlib,json,socket,struct,time,zipfile,sys
from collections import Counter
from datetime import datetime
from pathlib import Path
FIXTURES = [{'original_record': 330343, 'export_record': 330427, 'key': [17, '192.168.10.12', 33230, '255.255.255.255', 3289], 'start_us': 1499180811880972, 'end_us': 1499180811880990, 'fwd_packets': 13, 'bwd_packets': 0, 'original_fwd_bytes': 195, 'original_bwd_bytes': 0, 'export_fwd_bytes': 234, 'export_bwd_bytes': 0}, {'original_record': 315104, 'export_record': 315101, 'key': [17, '192.168.10.12', 40042, '255.255.255.255', 3289], 'start_us': 1499180846146172, 'end_us': 1499180846146194, 'fwd_packets': 13, 'bwd_packets': 0, 'original_fwd_bytes': 195, 'original_bwd_bytes': 0, 'export_fwd_bytes': 234, 'export_bwd_bytes': 0}, {'original_record': 291185, 'export_record': 291224, 'key': [17, '192.168.10.12', 40183, '255.255.255.255', 3289], 'start_us': 1499183568501380, 'end_us': 1499183568501398, 'fwd_packets': 13, 'bwd_packets': 0, 'original_fwd_bytes': 195, 'original_bwd_bytes': 0, 'export_fwd_bytes': 234, 'export_bwd_bytes': 0}, {'original_record': 261040, 'export_record': 261043, 'key': [6, '1.193.219.24', 443, '192.168.10.17', 39089], 'start_us': 1499197016278116, 'end_us': 1499197016280825, 'fwd_packets': 2, 'bwd_packets': 1, 'original_fwd_bytes': 258, 'original_bwd_bytes': 0, 'export_fwd_bytes': 258, 'export_bwd_bytes': 6}, {'original_record': 279402, 'export_record': 390171, 'key': [6, '1.193.219.24', 443, '192.168.10.17', 39089], 'start_us': 1499197016280829, 'end_us': 1499197017108756, 'fwd_packets': 2, 'bwd_packets': 3, 'original_fwd_bytes': 258, 'original_bwd_bytes': 0, 'export_fwd_bytes': 258, 'export_bwd_bytes': 18}, {'original_record': 316009, 'export_record': 289877, 'key': [6, '101.69.185.254', 443, '192.168.10.14', 55213], 'start_us': 1499189310386387, 'end_us': 1499189317323180, 'fwd_packets': 4, 'bwd_packets': 1, 'original_fwd_bytes': 152, 'original_bwd_bytes': 0, 'export_fwd_bytes': 152, 'export_bwd_bytes': 6}, {'original_record': 345579, 'export_record': 384749, 'key': [6, '1.9.56.9', 80, '192.168.10.5', 55781], 'start_us': 1499178125154340, 'end_us': 1499178125154415, 'fwd_packets': 1, 'bwd_packets': 1, 'original_fwd_bytes': 0, 'original_bwd_bytes': 0, 'export_fwd_bytes': 6, 'export_bwd_bytes': 6}, {'original_record': 361950, 'export_record': 388362, 'key': [6, '1.9.56.9', 80, '192.168.10.9', 4091], 'start_us': 1499178608348633, 'end_us': 1499178608348772, 'fwd_packets': 1, 'bwd_packets': 1, 'original_fwd_bytes': 0, 'original_bwd_bytes': 0, 'export_fwd_bytes': 6, 'export_bwd_bytes': 6}, {'original_record': 179463, 'export_record': 179461, 'key': [6, '101.69.185.254', 443, '192.168.10.14', 55212], 'start_us': 1499189310451476, 'end_us': 1499189310768979, 'fwd_packets': 2, 'bwd_packets': 1, 'original_fwd_bytes': 38, 'original_bwd_bytes': 0, 'export_fwd_bytes': 44, 'export_bwd_bytes': 6}]
def decode(b):
    if len(b)<14:return None
    offset=14;kind=int.from_bytes(b[12:14],"big")
    while kind in (0x8100,0x88a8,0x9100):
        if len(b)<offset+4:return None
        kind=int.from_bytes(b[offset+2:offset+4],"big");offset+=4
    if kind!=0x0800 or len(b)<offset+20:return None
    ihl=(b[offset]&15)*4;total=int.from_bytes(b[offset+2:offset+4],"big")
    if b[offset]>>4!=4 or ihl<20 or total<ihl or len(b)<offset+ihl:return None
    frag=int.from_bytes(b[offset+6:offset+8],"big")
    proto=b[offset+9];src=socket.inet_ntoa(b[offset+12:offset+16]);dst=socket.inet_ntoa(b[offset+16:offset+20])
    # Reject fragments: never pretend to reconstruct their transport contents.
    if frag&0x3fff:return {"fragment_pair":(proto,src,dst)}
    t=offset+ihl
    if proto==6:
        if len(b)<t+20:return None
        h=(b[t+12]>>4)*4
        if h<20 or len(b)<t+h or total<ihl+h:return None
        declared=total-ihl-h
    elif proto==17:
        if len(b)<t+8:return None
        h=8;udp=int.from_bytes(b[t+4:t+6],"big")
        if udp<8 or udp>total-ihl:return None
        declared=udp-8
    else:return None
    sp,dp=struct.unpack_from("!HH",b,t)
    return dict(key=(proto,src,sp,dst,dp),ip_total=total,ip_header=ihl,
                transport_header=h,declared_payload=declared,
                captured_after_transport=len(b)-(t+h),
                captured_beyond_ip_end=max(0,len(b)-(offset+total)),
                ip_truncated=len(b)<offset+total)
def scan(path,out,fixtures):
    counts=Counter();stats={str(x["original_record"]):Counter() for x in fixtures}
    lookup={}
    for x in fixtures:
        k=tuple(x["key"]);rev=(k[0],k[3],k[4],k[1],k[2])
        for key,direction in [(k,"fwd"),(rev,"bwd")]:lookup.setdefault(key,[]).append((x,direction))
    pairs={(k[0],k[1],k[3]) for k in lookup}
    with path.open("rb") as f,(out/"selected_packet_lengths.csv").open("w",newline="",encoding="utf-8") as of:
        h=f.read(24)
        formats={b"\xd4\xc3\xb2\xa1":("<",False),b"\xa1\xb2\xc3\xd4":(">",False),
                 b"\x4d\x3c\xb2\xa1":("<",True),b"\xa1\xb2\x3c\x4d":(">",True)}
        if len(h)!=24 or h[:4] not in formats:raise ValueError("Use the classic Tuesday _compat.pcap, not pcapng.")
        endian,nano=formats[h[:4]]
        if struct.unpack(endian+"I",h[20:24])[0]&0xffff!=1:raise ValueError("Ethernet capture required")
        w=csv.writer(of);w.writerow(["original_record","frame","epoch_us","direction","captured_length","wire_length","ip_total","ip_header","transport_header","declared_payload","captured_after_transport","captured_beyond_ip_end","ip_truncated"])
        last=time.monotonic();size=path.stat().st_size
        while True:
            rh=f.read(16)
            if not rh:break
            if len(rh)!=16:raise ValueError("Truncated PCAP record header")
            sec,frac,cap,wire=struct.unpack(endian+"IIII",rh)
            if cap>16*1024*1024:raise ValueError("Unexpected capture record size")
            b=f.read(cap)
            if len(b)!=cap:raise ValueError("Truncated packet data")
            counts["packets_scanned"]+=1;ts=sec*1000000+(frac//1000 if nano else frac)
            p=decode(b)
            if p and "fragment_pair" in p:
                if p["fragment_pair"] in pairs:counts["fragments_for_selected_address_pairs"]+=1
            elif p:
                for x,direction in lookup.get(p["key"],[]):
                    if x["start_us"]<=ts<=x["end_us"]:
                        s=stats[str(x["original_record"])]
                        s[direction+"_packets"]+=1
                        for field in ("declared_payload","captured_after_transport","captured_beyond_ip_end"):
                            s[direction+"_"+field]+=p[field]
                        s["truncated_packets"]+=int(p["ip_truncated"])
                        w.writerow([x["original_record"],counts["packets_scanned"],ts,direction,cap,wire]+[p[k] for k in ["ip_total","ip_header","transport_header","declared_payload","captured_after_transport","captured_beyond_ip_end","ip_truncated"]])
            now=time.monotonic()
            if now-last>=5:
                print(f"Read {f.tell()/size:.1%}; packets {counts['packets_scanned']:,}",flush=True);last=now
    result=[]
    for x in fixtures:
        s=stats[str(x["original_record"])]
        record=dict(fixture=x,observed=dict(s))
        record["packet_counts_match"]=all(s[d+"_packets"]==x[d+"_packets"] for d in ("fwd","bwd"))
        record["declared_payload_sums_match_original"]=all(s[d+"_declared_payload"]==x["original_"+d+"_bytes"] for d in ("fwd","bwd"))
        record["captured_after_transport_sums_match_export"]=all(s[d+"_captured_after_transport"]==x["export_"+d+"_bytes"] for d in ("fwd","bwd"))
        record["packet_evidence_usable"]=record["packet_counts_match"] and not s["truncated_packets"] and not counts["fragments_for_selected_address_pairs"]
        result.append(record)
    return {"capture_counts":dict(counts),"selected_examples":result}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pcap",type=Path,default=Path(r"D:\gnn-cyber-detection\data\raw\cicids2017\pcap\Tuesday-WorkingHours_compat.pcap"))
    p.add_argument("--output-root",type=Path,default=Path(r"D:\gnn-cyber-detection\artifacts\exporter_audit"))
    a=p.parse_args();pcap=a.pcap.resolve()
    if not pcap.is_file():raise FileNotFoundError(pcap)
    before=pcap.stat();out=a.output_root/("tuesday_payload_probe_"+datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    out.mkdir(parents=True,exist_ok=False)
    print("Reading Tuesday PCAP once; no TShark and no exporter rebuild.",flush=True)
    r=scan(pcap,out,FIXTURES)
    after=pcap.stat()
    if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns):raise ValueError("PCAP changed during reading")
    r.update(status="selected_packet_length_inspection_complete",pcap=str(pcap),
        pcap_size=before.st_size,pcap_hash_recomputed=False,input_modified=False,
        model_inference_performed=False,exporter_modified=False,full_compatibility_established=False,
        limitations=["Selected examples only, not an all-flow compatibility test.",
        "Uses export Unix start/last-seen bounds inclusively; original timestamp identity has not been independently validated.",
        "Bytes beyond the IPv4 total-length boundary are observed trailing bytes; no blanket assumption is made that all are padding.",
        "Fragments on any selected address pair mark all example conclusions unusable pending separate reassembly analysis.",
        "No packet payload content is written to outputs."])
    (out/"payload_length_report.json").write_text(json.dumps(r,indent=2),encoding="utf-8")
    for x in r["selected_examples"]:
        print(x["fixture"]["original_record"],"counts:",x["packet_counts_match"],
              "original/declaration:",x["declared_payload_sums_match_original"],
              "export/captured:",x["captured_after_transport_sums_match_export"],
              "usable:",x["packet_evidence_usable"])
    bundle=out/"tuesday_payload_probe_results.zip"
    with zipfile.ZipFile(bundle,"x",zipfile.ZIP_DEFLATED) as z:
        for n in ("payload_length_report.json","selected_packet_lengths.csv"):z.write(out/n,n)
    print("Upload:",bundle)
if __name__=="__main__":
    try:main()
    except Exception as e:print("INSPECTION STOPPED:",e,file=sys.stderr);sys.exit(1)
