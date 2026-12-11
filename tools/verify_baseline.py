"""Verify the frozen design baseline against its release manifest (bootstrap step 1): every listed file present with
the recorded size and SHA-256, no unlisted file, and the package tree digest equal to the declared one and to
design/baseline.lock.json. Committed files under the baseline are checked too (git ls-files)."""
import hashlib,json,os,sys
import pathlib
root=sys.argv[1] if len(sys.argv)>1 else str(pathlib.Path(__file__).resolve().parents[1]/"design"/"baseline"); m=json.load(open(os.path.join(root,'release-manifest.json')))
def sha(p):
    h=hashlib.sha256(); h.update(open(p,'rb').read()); return h.hexdigest()
bad=[];missing=[]
for f in m['files']:
    p=os.path.join(root,f['path'])
    if not os.path.exists(p): missing.append(f['path']); continue
    if sha(p)!=f['sha256'] or os.path.getsize(p)!=f['bytes']: bad.append(f['path'])
tree=hashlib.sha256("".join(f"{x['sha256']}  {x['path']}\n" for x in m['files']).encode()).hexdigest()
listed={f['path'] for f in m['files']}
extra=[]
for d,ds,fs in os.walk(root):
    ds[:]=[x for x in ds if x not in {'archive','__pycache__','.hypothesis'}]
    for fn in fs:
        r=os.path.relpath(os.path.join(d,fn),root)
        if r not in listed and fn not in {'19-release-manifest.md','release-manifest.json'} and not fn.endswith(('.zip','.pyc')): extra.append(r)
# Files committed under the baseline must also be listed: the filesystem walk above skips caches that local runs create,
# so a committed cache file would otherwise go unnoticed (found when PR 2 showed tracked __pycache__ files).
import subprocess
g=subprocess.run(["git","-C",root,"ls-files","-z","--","."],capture_output=True)
if g.returncode==0:
    for r in filter(None,g.stdout.decode().split("\0")):
        if r not in listed and os.path.basename(r) not in {'19-release-manifest.md','release-manifest.json'} and r not in extra: extra.append("tracked:"+r)
print(json.dumps({"entries":len(m['files']),"mismatched":bad,"missing":missing,"unlisted_extra":extra,"tree_recomputed":tree,"tree_declared":m['package_tree_sha256'],"tree_ok":tree==m['package_tree_sha256']},indent=1))
lock=json.load(open(os.path.join(os.path.dirname(root),'baseline.lock.json')))
if lock['package_tree_sha256']!=tree or lock['version']!=m['version']: print('baseline.lock.json disagrees'); sys.exit(1)
sys.exit(1 if bad or missing or extra or tree!=m['package_tree_sha256'] else 0)
