"""Add diagnostic logging to an isolated V8 JAR; replay only bundled padding_context.pcap."""
import argparse,hashlib,json,os,subprocess,sys,zipfile
from datetime import datetime
from pathlib import Path
EXPECTED_JAR='d6918ee8c29aec2185d50c656f38f9e58b756892fb31943d80791b0a07e2ef7d'
EXPECTED_SOURCE='978436414f06c3843fcb72bd9f7d52965172a2bd1d0b82aa26d979dbab679022'
EXPECTED_FIXTURE='e4b7f2e33963bb591d2e2a4b093ba634af236f8b523c40f6e35d6c97a8225cf7'
OLD='System.err.println("PAYLOAD_EXPERIMENT_UNSUPPORTED_PACKET");'
NEW='''System.err.println("V8_PACKET_DIAGNOSTIC"
                + " epoch_us=" + packet.getCaptureHeader().timestampInMicros()
                + " ip_offset=" + ip + " transport_offset=" + transport
                + " parsed_transport_header=" + header + " udp_branch=" + udpPacket
                + " ip_total=" + total + " available=" + available
                + " declared_transport_length=" + declared + " captured_length=" + packet.size()
                + " ip_version_ihl=" + packet.getUByte(ip)
                + " ip_protocol=" + packet.getUByte(ip + 9));
            System.err.println("PAYLOAD_EXPERIMENT_UNSUPPORTED_PACKET");'''

def sha(p):
 with p.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()
def check(p,expected):
 if not p.is_file() or sha(p)!=expected:raise ValueError('Missing or changed input: '+str(p))
def inject(s):
 if s.count(OLD)!=1:raise ValueError('Expected exactly one diagnostic insertion point')
 return s.replace(OLD,NEW)
def parse_events(text):
 return [dict(item.split('=',1) for item in line.split()[1:]) for line in text.splitlines() if line.startswith('V8_PACKET_DIAGNOSTIC ')]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'))
 p.add_argument('--audit-dir',type=Path,default=Path(r'D:\gnn-cyber-detection\artifacts\exporter_audit\payload_candidate_v8_20261202_235425_702583'))
 a=p.parse_args();root=a.project_root.resolve();audit=a.audit_dir.resolve()
 if os.name!='nt':raise RuntimeError('Run on Windows with the existing JDK 8')
 pkg=root/'tools/CICFlowMeter_payload_candidate_v8'
 source=pkg/'patched/PacketReader.java';check(source,EXPECTED_SOURCE)
 cap=pkg/'fixtures/padding_context.pcap';check(cap,EXPECTED_FIXTURE)
 jar=audit/'CICFlowMeter-legacy-candidate.jar';check(jar,EXPECTED_JAR)
 manifest_path=audit/'experiment_manifest.json';manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
 if manifest['candidate_jar_sha256']!=EXPECTED_JAR:raise ValueError('Unexpected candidate manifest')
 lib=audit/'runtime/CICFlowMeter-4.0/lib';native=lib/'native/jnetpcap.dll';check(native,manifest['native_jnetpcap_sha256'])
 dependencies=[]
 for name,expected in manifest['runtime_jar_hashes'].items():
  if name==jar.name:continue
  dep=lib/name;check(dep,expected);dependencies.append(dep)
 home=os.environ.get('JAVA_HOME')
 if not home:raise RuntimeError('JAVA_HOME is not set')
 java=Path(home)/'bin/java.exe';javac=Path(home)/'bin/javac.exe'
 version=subprocess.run([str(javac),'-version'],capture_output=True,text=True,check=True)
 if 'javac 1.8.' not in version.stdout+version.stderr:raise ValueError('Expected JDK 8')
 tracked={q:sha(q) for q in [source,cap,jar,native,manifest_path,*dependencies]}
 out=audit.parent/('v8_packet_diagnostic_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'));out.mkdir(exist_ok=False)
 src=out/'PacketReader.java';src.write_text(inject(source.read_text(encoding='utf-8')),encoding='utf-8')
 classes=out/'classes';classes.mkdir();compilelog=out/'compile.log'
 print('Compiling logging-only reader copy...',flush=True)
 with compilelog.open('w',encoding='utf-8') as log:
  result=subprocess.run([str(javac),'-encoding','UTF-8','-source','8','-target','8','-cp',os.pathsep.join(map(str,[jar,*dependencies])),'-d',str(classes),str(src)],stdout=log,stderr=subprocess.STDOUT)
 if result.returncode:raise RuntimeError('Compilation failed; send '+str(compilelog))
 replacements={q.relative_to(classes).as_posix():q for q in classes.rglob('*.class')}
 if 'cic/cs/unb/ca/jnetpcap/PacketReader.class' not in replacements:raise RuntimeError('Compiled reader missing')
 diagnostic=out/'CICFlowMeter-v8-diagnostic.jar'
 with zipfile.ZipFile(jar) as original,zipfile.ZipFile(diagnostic,'x',zipfile.ZIP_DEFLATED) as z:
  if original.testzip() is not None:raise ValueError('Corrupt source JAR')
  if any(n.upper().startswith('META-INF/') and n.upper().endswith(('.SF','.RSA','.DSA')) for n in original.namelist()):raise ValueError('Signed JAR cannot be modified')
  for item in original.infolist():
   if item.filename not in replacements:z.writestr(item,original.read(item.filename))
  for name,q in replacements.items():z.write(q,name)
 flows=out/'flows';flows.mkdir();logpath=out/'padding_context_export.log'
 print('Replaying only the small padding_context fixture (11,406 packets)...',flush=True)
 with logpath.open('w',encoding='utf-8') as log:
  result=subprocess.run([str(java),'-Xmx512m',f'-Djava.library.path={lib / "native"}','-cp',os.pathsep.join(map(str,[diagnostic,*dependencies])),'cic.cs.unb.ca.ifm.Cmd',str(cap),str(flows)],cwd=out,stdout=log,stderr=subprocess.STDOUT)
 text=logpath.read_text(encoding='utf-8',errors='replace');events=parse_events(text)
 for q,expected in tracked.items():check(q,expected)
 report={'status':'diagnostic_run_complete' if result.returncode==0 else 'exporter_failed','export_exit_code':result.returncode,
  'events':events,'unsupported_marker_count':text.count('PAYLOAD_EXPERIMENT_UNSUPPORTED_PACKET'),
  'fragment_fallback_count':text.count('PAYLOAD_EXPERIMENT_FRAGMENT_FALLBACK'),
  'original_jar_sha256':EXPECTED_JAR,'diagnostic_jar_sha256':sha(diagnostic),'fixture_sha256':EXPECTED_FIXTURE,
  'reader_source_sha256':sha(src),'existing_artifacts_modified':False,'model_inference_performed':False,
  'full_capture_scanned':False,'full_exporter_compatibility_established':False,
  'scope':'Logging-only diagnostic; unsupported packet handling and all length calculations remain unchanged.'}
 reportpath=out/'packet_reader_diagnostic.json';reportpath.write_text(json.dumps(report,indent=2),encoding='utf-8')
 bundle=out/'v8_packet_reader_diagnostic_results.zip'
 with zipfile.ZipFile(bundle,'x',zipfile.ZIP_DEFLATED) as z:
  for q in [reportpath,compilelog,logpath,src,Path(__file__).resolve(),*flows.glob('*.csv')]:z.write(q,q.name)
 print(json.dumps(report,indent=2));print('Upload:',bundle)
if __name__=='__main__':
 try:main()
 except Exception as e:print('DIAGNOSTIC STOPPED:',e,file=sys.stderr);sys.exit(1)
