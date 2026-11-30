"""Extract three selected Monday endpoint pairs from classic Ethernet PCAP.

Read-only source; bounded packet-at-a-time memory. No timestamp shifts,
deduplication, flow segmentation, exporter changes, or model inference.
Requires Python 3.11+. Does not accept PCAPNG; use the compatibility PCAP.
"""
import argparse
import csv
import hashlib
import ipaddress
import json
import struct
import zipfile
from collections import Counter
from contextlib import ExitStack
from datetime import datetime
from pathlib import Path

TARGETS = [
    (170343, "tcp_60537", "192.168.10.19", 60537, "212.77.101.100", 443, 6),
    (254659, "tcp_39778", "192.168.10.17", 39778, "93.184.216.172", 443, 6),
    (327607, "udp_55421", "192.168.10.15", 55421, "192.168.10.3", 53, 17),
]
MAGIC = {b"\xd4\xc3\xb2\xa1": ("<", 1000000),
         b"\xa1\xb2\xc3\xd4": (">", 1000000),
         b"\x4d\x3c\xb2\xa1": ("<", 1000000000),
         b"\xa1\xb2\x3c\x4d": (">", 1000000000)}


def references(path, targets):
    wanted = {t[0]: t for t in targets}
    found = []
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.reader(handle)
        headers = [h.strip() for h in next(reader)]
        for record, row in enumerate(reader, 1):
            if record not in wanted:
                continue
            if len(row) != len(headers):
                raise ValueError(f"Malformed original CSV record {record}")
            t = wanted[record]
            actual = []
            for name in ("Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol"):
                if headers.count(name) != 1:
                    raise ValueError(f"Ambiguous original CSV column: {name}")
                actual.append(row[headers.index(name)].strip())
            if actual != [str(x) for x in t[2:]]:
                raise ValueError(f"Reference endpoints changed at record {record}: {actual}")
            found.append({"parsed_source_record": record, "fixture": t[1],
                          "fields": [{"column_position": i + 1, "column_name": h,
                                      "original_value": row[i]} for i, h in enumerate(headers)]})
            if len(found) == len(wanted):
                break
    if len(found) != len(wanted):
        raise ValueError("Some selected original CSV records were not found")
    with path.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    return {"source_csv": str(path.resolve()), "source_sha256": digest,
            "records": found, "duplicate_headers_preserved_by_position": True}


def extract(source, destination, targets=TARGETS):
    lookup, address_pairs = {}, set()
    for _, name, a, ap, b, bp, proto in targets:
        a, b = ipaddress.IPv4Address(a).packed, ipaddress.IPv4Address(b).packed
        lookup[(a, ap, b, bp, proto)] = (name, "forward")
        lookup[(b, bp, a, ap, proto)] = (name, "backward")
        address_pairs.update(((a, b, proto), (b, a, proto)))
    stats = {t[1]: {"selected_packets": 0, "selected_bytes": 0,
                     "first_epoch_ns": None, "last_epoch_ns": None,
                     "timestamps_decreased": 0, "truncated_packets": 0} for t in targets}
    counts, last, digest = Counter(), {}, hashlib.sha256()
    initial_stat = source.stat()
    with ExitStack() as stack:
        handle = stack.enter_context(source.open("rb"))
        header = handle.read(24)
        if len(header) != 24 or header[:4] not in MAGIC:
            raise ValueError("Expected classic PCAP, not PCAPNG. Use Monday-WorkingHours_compat.pcap.")
        order, resolution = MAGIC[header[:4]]
        major, minor, _, _, snaplen, link = struct.unpack(order + "HHIIII", header[4:])
        if (major, minor) != (2, 4) or (link & 0xffff) != 1:
            raise ValueError("Only version 2.4 Ethernet PCAP is supported")
        digest.update(header)
        outputs, writers = {}, {}
        for name in stats:
            outputs[name] = stack.enter_context((destination / (name + ".pcap")).open("xb"))
            outputs[name].write(header)
            text = stack.enter_context((destination / (name + "_packets.csv")).open("x", newline="", encoding="utf-8"))
            writers[name] = csv.writer(text)
            writers[name].writerow(["source_frame", "epoch_ns", "direction", "source_ip", "source_port",
                                    "destination_ip", "destination_port", "protocol", "tcp_flags",
                                    "captured_length", "wire_length"])
        while True:
            record_header = handle.read(16)
            if not record_header:
                break
            if len(record_header) != 16:
                raise ValueError("Incomplete PCAP record header")
            sec, fraction, size, wire = struct.unpack(order + "IIII", record_header)
            if size > 16 * 1024 * 1024 or size > snaplen or size > wire or fraction >= resolution:
                raise ValueError("Invalid or oversized PCAP record")
            packet = handle.read(size)
            if len(packet) != size:
                raise ValueError("Incomplete PCAP packet data")
            digest.update(record_header); digest.update(packet)
            counts["scanned_packets"] += 1
            if counts["scanned_packets"] % 1000000 == 0:
                print(f"Scanned {counts['scanned_packets']:,} packets...", flush=True)
            if len(packet) < 14:
                counts["short_ethernet_frames"] += 1
                continue
            offset, ethertype = 14, struct.unpack_from("!H", packet, 12)[0]
            while ethertype in (0x8100, 0x88a8, 0x9100):
                if len(packet) < offset + 4:
                    raise ValueError("Truncated VLAN header")
                ethertype = struct.unpack_from("!H", packet, offset + 2)[0]
                offset += 4
            if ethertype != 0x0800:
                counts["non_ipv4_frames"] += 1
                continue
            if len(packet) < offset + 20:
                raise ValueError("Truncated IPv4 header; endpoint filtering cannot be certified")
            ihl = (packet[offset] & 15) * 4
            if packet[offset] >> 4 != 4 or ihl < 20 or len(packet) < offset + ihl:
                raise ValueError("Invalid IPv4 header")
            a, b = packet[offset+12:offset+16], packet[offset+16:offset+20]
            proto = packet[offset+9]
            if (a, b, proto) not in address_pairs:
                continue
            fragment = struct.unpack_from("!H", packet, offset + 6)[0]
            if fragment & 0x3fff:
                raise ValueError("Fragmented IPv4 traffic on selected address pair: requires separate reassembly audit")
            start = offset + ihl
            ip_size = struct.unpack_from("!H", packet, offset + 2)[0]
            minimum = 20 if proto == 6 else 8
            if ip_size < ihl + minimum or len(packet) < start + minimum:
                raise ValueError("Short transport header on selected address pair")
            ap, bp = struct.unpack_from("!HH", packet, start)
            target = lookup.get((a, ap, b, bp, proto))
            if target is None:
                continue
            name, direction = target
            s = stats[name]
            s["selected_packets"] += 1; s["selected_bytes"] += 16 + size
            if s["selected_bytes"] > 256 * 1024 * 1024:
                raise ValueError("Selected endpoint exceeds 256 MiB; narrow fixture scope before continuing")
            epoch_ns = sec * 1000000000 + fraction * (1000000000 // resolution)
            s["timestamps_decreased"] += int(name in last and epoch_ns < last[name])
            last[name] = epoch_ns
            s["first_epoch_ns"] = epoch_ns if s["first_epoch_ns"] is None else min(s["first_epoch_ns"], epoch_ns)
            s["last_epoch_ns"] = epoch_ns if s["last_epoch_ns"] is None else max(s["last_epoch_ns"], epoch_ns)
            s["truncated_packets"] += int(size < wire)
            outputs[name].write(record_header + packet)
            writers[name].writerow([counts["scanned_packets"], epoch_ns, direction,
                                    str(ipaddress.IPv4Address(a)), ap, str(ipaddress.IPv4Address(b)), bp,
                                    proto, hex(packet[start+13]) if proto == 6 else "", size, wire])
    final_stat = source.stat()
    if (initial_stat.st_size, initial_stat.st_mtime_ns) != (final_stat.st_size, final_stat.st_mtime_ns):
        raise ValueError("Source capture changed during extraction")
    if any(s["selected_packets"] == 0 for s in stats.values()):
        raise ValueError("One or more selected endpoint pairs had no packets")
    for name, s in stats.items():
        with (destination / (name + ".pcap")).open("rb") as h:
            s["pcap_sha256"] = hashlib.file_digest(h, "sha256").hexdigest()
    return {"status": "extraction_complete", "source_pcap": str(source.resolve()),
            "source_sha256": digest.hexdigest(), "counts": dict(counts), "fixtures": stats,
            "scope": "All packets matching each selected IPv4 endpoint pair in both directions, across the whole capture; may contain multiple flow segments or reused connections.",
            "timestamps_shifted": False, "packet_bytes_modified": False,
            "input_modified": False, "model_inference_performed": False,
            "compatibility_approved": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path(r"D:\gnn-cyber-detection"))
    args = parser.parse_args()
    source = args.project_root / "data/raw/cicids2017/pcap/Monday-WorkingHours_compat.pcap"
    original = args.project_root / "data/raw/cicids2017/extracted/Monday-WorkingHours.pcap_ISCX.csv"
    if not source.is_file():
        raise FileNotFoundError(source)
    reference = references(original, TARGETS)
    output = args.project_root / "artifacts/exporter_audit" / (
        "monday_long_fixtures_" + datetime.now().strftime("%Y%m%d_%H%M%S_%f"))
    output.mkdir(parents=True, exist_ok=False)
    print(f"Output directory: {output}", flush=True)
    print("Reading capture one packet at a time...", flush=True)
    report = extract(source, output)
    (output / "extraction_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (output / "original_long_references.json").write_text(json.dumps(reference, indent=2), encoding="utf-8")
    bundle = output / "monday_long_fixtures.zip"
    files = sorted(p for p in output.iterdir() if p.suffix in (".json", ".csv", ".pcap"))
    with zipfile.ZipFile(bundle, "x", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            archive.write(path, path.name)
    print("\nLONG FIXTURE EXTRACTION COMPLETE")
    for name, s in report["fixtures"].items():
        print(f"{name}: {s['selected_packets']:,} packets")
    print(f"Upload this ZIP: {bundle}")


if __name__ == "__main__":
    main()
