"""Install the UI update with a timestamped backup. Backend and model stay unchanged."""
import argparse,hashlib,json,shutil
from datetime import datetime
from pathlib import Path

def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def install(root):
    source=Path(__file__).resolve().parent/'index.html'
    target=root/'gnn_dashboard/web/index.html'
    server=root/'gnn_dashboard/server.py'
    if not server.is_file() or not target.is_file():raise FileNotFoundError('Install GNN Dashboard v1 first. Expected gnn_dashboard/server.py and web/index.html.')
    before=sha(server)
    backup=root/'gnn_dashboard/ui_backups'/datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    backup.mkdir(parents=True,exist_ok=False)
    shutil.copy2(target,backup/'index.html')
    temporary=target.with_name('index.html.v2.partial')
    temporary.write_bytes(source.read_bytes());temporary.replace(target)
    if sha(target)!=sha(source) or sha(server)!=before:raise RuntimeError('Post-update integrity check failed')
    report={'status':'ui_upgrade_complete','backup':str(backup/'index.html'),'installed_ui_sha256':sha(target),'server_unchanged':True,'model_modified':False}
    (backup/'upgrade_report.json').write_text(json.dumps(report,indent=2),encoding='utf8')
    print(json.dumps(report,indent=2));print('UI UPGRADE COMPLETE. Open your dashboard and press Ctrl+F5.')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--project-root',type=Path,default=Path(r'D:\gnn-cyber-detection'));args=p.parse_args();install(args.project_root.resolve())
