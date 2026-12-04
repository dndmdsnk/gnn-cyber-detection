import unittest,struct,socket,tempfile,csv
from pathlib import Path
from tuesday_fixtures import extract,compare_tuesday
from payload_probe import decode

def packet(proto,payload,pad=0):
    ip=bytearray(20);ip[0]=0x45;ip[9]=proto
    ip[12:16]=socket.inet_aton('10.0.0.1');ip[16:20]=socket.inet_aton('10.0.0.2')
    transport=bytearray(20 if proto==6 else 8)
    struct.pack_into('!HH',transport,0,1234,80)
    if proto==6:transport[12]=0x50
    else:struct.pack_into('!H',transport,4,8+len(payload))
    struct.pack_into('!H',ip,2,20+len(transport)+len(payload))
    return bytes(12)+b'\x08\x00'+ip+transport+payload+bytes(pad)
class Tests(unittest.TestCase):
    def test_tcp_padding(self):
        p=decode(packet(6,b'',6));self.assertEqual(p['declared_payload'],0);self.assertEqual(p['captured_beyond_ip_end'],6)
    def test_udp_padding(self):
        p=decode(packet(17,bytes(15),3));self.assertEqual(p['declared_payload'],15);self.assertEqual(p['captured_after_transport'],18)
    def test_udp_length_beyond_ip_rejected(self):
        b=bytearray(packet(17,bytes(15),3));b[38:40]=struct.pack('!H',100);self.assertIsNone(decode(b))
    def test_fragment_rejected(self):
        b=bytearray(packet(6,b''));b[20:22]=b'\x20\x00';self.assertIn('fragment_pair',decode(b))
    def test_extract_preserves_packets_and_context(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);cap=root/'input.pcap';tcp=packet(6,b'');udp=packet(17,bytes(15),3)
            gh=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)
            content=gh+b''.join(struct.pack('<IIII',1,n,len(b),len(b))+b for n,b in [(0,tcp),(1,udp)])
            cap.write_bytes(content)
            x={'original_record':1,'key':[17,'10.0.0.1',1234,'10.0.0.2',80],'start_us':1000001,'end_us':1000001,'fwd_packets':1,'bwd_packets':0}
            outputs=extract(cap,root/'out',[x]);self.assertEqual(outputs[0][1].read_bytes(),content);self.assertEqual(cap.read_bytes(),content)
    def test_comparison_requires_unique_exact_core(self):
        x={'original_record':1,'key':[6,'10.0.0.1',1234,'10.0.0.2',80],'start_us':1,'end_us':2,'fwd_packets':1,'bwd_packets':1,'original_fwd_bytes':0,'original_bwd_bytes':0}
        row={'Protocol':'6','Src IP':'10.0.0.1','Src Port':'1234','Dst IP':'10.0.0.2','Dst Port':'80','Export Flow Start Unix Us':'1','Export Flow Last Seen Unix Us':'2','Flow Duration':'1','Total Fwd Packet':'1','Total Bwd packets':'1','Total Length of Fwd Packet':'0','Total Length of Bwd Packet':'0','Export Metadata Version':'payload_candidate_v8'}
        row.update({f'extra_{i}':'0' for i in range(95-len(row))})
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'x.csv'
            def write(rows):
                with p.open('w',newline='') as h:
                    w=csv.DictWriter(h,fieldnames=list(row));w.writeheader();w.writerows(rows)
            write([row]);self.assertTrue(compare_tuesday(p,x)['passed'])
            write([row,row]);self.assertFalse(compare_tuesday(p,x)['passed'])
            row['Total Length of Fwd Packet']='6';write([row]);self.assertFalse(compare_tuesday(p,x)['passed'])
if __name__=='__main__':unittest.main()
