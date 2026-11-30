"""Local dashboard for the existing frozen prepared-CSV inference script."""
import argparse,base64,csv,hashlib,importlib.util,io,ipaddress,json,secrets,subprocess,sys,threading,time,webbrowser
from datetime import datetime,timezone
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
HERE=Path(__file__).resolve().parent
RUN='artifacts/training/hybrid_20261023_170426_614753'
TOKEN=secrets.token_urlsafe(32)
LOCK=threading.Lock()
STATE={'status':'idle','logs':[],'result':None}
ROOT=None

def digest(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def preflight():
    checks=[]
    expected=json.loads((HERE/'source_hashes.json').read_text())
    for name,h in expected.items():
        p=ROOT/'scripts'/name
        ok=p.is_file() and digest(p)==h
        checks.append({'name':name,'ok':ok,'detail':'Verified uploaded source' if ok else 'Missing or changed since uploaded source'})
    for rel in [RUN+'/best.pt',RUN+'/decision_threshold.json','artifacts/preprocessing/numeric_preprocessor.json']:
        checks.append({'name':rel,'ok':(ROOT/rel).is_file(),'detail':'Present' if (ROOT/rel).is_file() else 'Missing'})
    for name in ['numpy','pandas','torch','torch_geometric']:
        ok=importlib.util.find_spec(name) is not None
        checks.append({'name':name,'ok':ok,'detail':'Installed' if ok else 'Not available in this Python environment'})
    return checks

def inputs():
    found={}
    for folder in ['artifacts/inference_inputs','artifacts/csv_inference']:
        for p in (ROOT/folder).glob('*/input_flows.csv'):
            if p.is_file():found[str(p.relative_to(ROOT))]=p.stat().st_size
    return [{'path':k,'bytes':v} for k,v in sorted(found.items(),reverse=True)]

def prepare_input(data):
    if data.get('complete_window') is not True:raise ValueError('Confirm that this is a complete prepared five-minute window.')
    networks=[ipaddress.ip_network(x.strip(),strict=False) for x in data.get('internal_cidrs','').split(',') if x.strip()]
    if not networks:raise ValueError('Enter at least one internal network CIDR.')
    if data.get('upload_base64'):
        raw=base64.b64decode(data['upload_base64'],validate=True)
    else:
        allowed={x['path'] for x in inputs()};selected=data.get('input_path','')
        if selected not in allowed:raise ValueError('Select a discovered input CSV or upload a prepared CSV.')
        p=(ROOT/selected).resolve()
        if not p.is_relative_to(ROOT.resolve()):raise ValueError('Input outside project root')
        if p.stat().st_size>32*1024**2:raise ValueError('Demo input limit: 32 MiB')
        raw=p.read_bytes()
    if len(raw)>32*1024**2:raise ValueError('Demo input limit: 32 MiB')
    reader=csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
    header=reader.fieldnames or []
    if len(set(header))!=len(header):raise ValueError('Duplicate CSV column names')
    if {'Label','target_binary','split'}&set(header):raise ValueError('Use a label-free prepared CSV; raw dataset CSVs are not supported.')
    config=json.loads((ROOT/'artifacts/preprocessing/numeric_preprocessor.json').read_text())
    required=set(config['input_features'])|{'Source IP','Destination IP','window_start','window_end','source_file','source_record'}
    missing=required-set(header)
    if missing:raise ValueError('Missing prepared columns: '+', '.join(sorted(missing)))
    count=0;windows=set()
    for row in reader:
        if None in row or any(v is None for v in row.values()):raise ValueError('Malformed CSV row')
        count+=1
        if count>100000:raise ValueError('Demo limit: 100,000 flows per window')
        windows.add((row['window_start'],row['window_end']))
    if not count or len(windows)!=1:raise ValueError('Supply exactly one nonempty complete window')
    stamp=datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')
    out=ROOT/'artifacts/dashboard_runs'/stamp;out.mkdir(parents=True,exist_ok=False)
    p=out/'input_flows.csv';p.write_bytes(raw)
    return p,out,[str(n) for n in networks]

def aggregate(alerts,cidrs):
    nets=[ipaddress.ip_network(n) for n in cidrs];groups={};directions={k:0 for k in ['internal_to_internal','external_to_internal','internal_to_external','external_to_external']}
    for a in alerts:
        def internal(ip):return any(ipaddress.ip_address(ip) in n for n in nets)
        direction=('internal' if internal(a['source_ip']) else 'external')+'_to_'+('internal' if internal(a['destination_ip']) else 'external')
        directions[direction]+=1
        key=tuple(a[x] for x in ['window_start','window_end','source_ip','destination_ip','protocol','destination_port'])
        if key not in groups:groups[key]={x:a[x] for x in ['window_start','window_end','source_ip','destination_ip','protocol','destination_port']}|{'direction':direction,'flow_count':0,'maximum_score':0}
        groups[key]['flow_count']+=1;groups[key]['maximum_score']=max(groups[key]['maximum_score'],a['attack_score'])
    return sorted(groups.values(),key=lambda g:g['flow_count'],reverse=True),directions

def collect_result(path,out,cidrs):
    path=path.resolve();base=(ROOT/'artifacts/csv_inference').resolve()
    if not path.is_relative_to(base):raise ValueError('Unexpected inference output directory')
    summary=json.loads((path/'summary.json').read_text());alerts=[]
    with (path/'alerts.jsonl').open(encoding='utf8') as f:
        for line in f:
            if line.strip():alerts.append(json.loads(line))
    if summary['status']!='passed' or len(alerts)!=summary['flagged_flows']:raise ValueError('Inference output count mismatch')
    if summary['flagged_flows']+summary['unflagged_flows']!=summary['input_rows']:raise ValueError('Summary totals differ')
    for a in alerts:
        if a['checkpoint_sha256']!=summary['checkpoint_sha256'] or a['decision_policy_sha256']!=summary['decision_policy_sha256'] or not a['attack_score']>=summary['threshold']:raise ValueError('Alert policy inconsistency')
    groups,directions=aggregate(alerts,cidrs)
    result={'summary':summary,'alerts':alerts,'groups':groups,'directions':directions,'internal_cidrs':cidrs,'inference_output':str(path),'dashboard_output':str(out)}
    (out/'dashboard_results.json').write_text(json.dumps(result,indent=2,allow_nan=False),encoding='utf8')
    return result

def worker(path,out,cidrs):
    started=time.monotonic();result_path=None
    try:
        cmd=[sys.executable,'-u',str(ROOT/'scripts/predict_prepared_csv.py'),'--input',str(path),'--device','cpu']
        with (out/'inference.log').open('w',encoding='utf8') as log:
            proc=subprocess.Popen(cmd,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8',errors='replace')
            for line in proc.stdout:
                log.write(line);log.flush()
                if line.startswith('Results saved: '):result_path=Path(line.split('Results saved: ',1)[1].strip())
                with LOCK:STATE['logs']=(STATE['logs']+[line.rstrip()])[-200:]
            code=proc.wait()
        if code or result_path is None:raise RuntimeError('Inference failed. Read the log below; no completed result is displayed.')
        result=collect_result(result_path,out,cidrs)
        result['elapsed_seconds']=round(time.monotonic()-started,2)
        with LOCK:STATE.update(status='complete',result=result)
    except Exception as e:
        with LOCK:STATE.update(status='error',error=str(e))

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def send(self,code,value,kind='application/json'):
        raw=json.dumps(value,allow_nan=False).encode() if kind=='application/json' else value
        self.send_response(code);self.send_header('Content-Type',kind);self.send_header('Content-Length',str(len(raw)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(raw)
    def valid_host(self):return self.headers.get('Host') in [f'127.0.0.1:{self.server.server_port}',f'localhost:{self.server.server_port}']
    def do_GET(self):
        if not self.valid_host():return self.send(403,{'error':'Invalid host'})
        if self.path=='/':return self.send(200,(HERE/'web/index.html').read_bytes(),'text/html; charset=utf-8')
        if self.path=='/api/config':return self.send(200,{'token':TOKEN,'inputs':inputs(),'checks':preflight(),'project_root':str(ROOT)})
        if self.path=='/api/status':
            with LOCK:s=dict(STATE)
            return self.send(200,s)
        self.send(404,{'error':'Not found'})
    def do_POST(self):
        if not self.valid_host() or self.headers.get('X-Dashboard-Token')!=TOKEN:return self.send(403,{'error':'Invalid request token'})
        if self.path!='/api/run':return self.send(404,{'error':'Not found'})
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<46*1024**2:raise ValueError('Invalid request size')
            data=json.loads(self.rfile.read(n))
            with LOCK:
                if STATE['status']=='running':return self.send(409,{'error':'Detection already running'})
                checks=preflight()
                if not all(c['ok'] for c in checks):raise ValueError('Setup checks failed. Review the setup panel.')
                p,out,cidrs=prepare_input(data)
                STATE.clear();STATE.update(status='running',logs=['Starting frozen CPU inference...'],result=None)
            threading.Thread(target=worker,args=(p,out,cidrs),daemon=True).start();self.send(202,{'status':'running'})
        except Exception as e:self.send(400,{'error':str(e)})

def main():
    global ROOT
    p=argparse.ArgumentParser();p.add_argument('--project-root',type=Path,default=HERE.parent);p.add_argument('--port',type=int,default=8765);p.add_argument('--no-browser',action='store_true');args=p.parse_args();ROOT=args.project_root.resolve()
    server=ThreadingHTTPServer(('127.0.0.1',args.port),Handler)
    url=f'http://127.0.0.1:{server.server_port}';print('GNN dashboard: '+url);print('Keep this terminal open. Ctrl+C stops the dashboard.')
    if not args.no_browser:webbrowser.open(url)
    try:server.serve_forever()
    except KeyboardInterrupt:print('\nDashboard stopped.')
    finally:server.server_close()
if __name__=='__main__':main()
