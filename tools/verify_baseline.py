"""Verify the frozen design baseline against its release manifest (bootstrap step 1): every listed file present with
the recorded size and SHA-256, no unlisted file, and the package tree digest equal to the declared one and to
design/baseline.lock.json. Committed files under the baseline are checked too (git ls-files).

P0C-05: the manifest and the lock lie beside the files they describe, so whoever changes a contract can rewrite both. The approved
values are therefore constants here (this file is protected): the tree digest, and the digests of the two manifest files, which no
manifest lists (the validator takes its tool versions from release-manifest.json). The implementation kit's inventory names the same
tree. A new approved baseline changes these constants in the governance request that brings it. Without git the committed files
cannot be checked, and that is a failure."""
import hashlib,json,os,sys
TREE="d55726797321e1021ebbdd6738b6302d270187d784fe7ba5ca7d52ad14496fd1"
MANIFESTS={"release-manifest.json":"a8a0a710affacaa14913630df7f067f5b1ef4abf41c83b421c9961e124755082","19-release-manifest.md":"e71834aa0feffab3f5a26c8398fd957cf2e53a69655f62a633a4011d75f01fa9"}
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
        if r not in listed and r not in MANIFESTS and not fn.endswith(('.zip','.pyc')): extra.append(r)
# Files committed under the baseline must also be listed: the filesystem walk above skips caches that local runs create,
# so a committed cache file would otherwise go unnoticed (found when PR 2 showed tracked __pycache__ files).
import subprocess
g=subprocess.run(["git","-C",root,"ls-files","-z","--","."],capture_output=True)
for r in filter(None,os.fsdecode(g.stdout).split("\0")):
    if r not in listed and r not in MANIFESTS and r not in extra: extra.append("tracked:"+r)
pinned=[]
if g.returncode or not g.stdout: pinned.append("git cannot list the committed files: "+(os.fsdecode(g.stderr).strip() or "none"))
if tree!=TREE: pinned.append("the tree is not the approved baseline's "+TREE)
for name,want in MANIFESTS.items():
    p=os.path.join(root,name)
    if not os.path.isfile(p) or sha(p)!=want: pinned.append(name+" is not the approved baseline's")
inv=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(root))),"implementation","baseline-inventory.json")
try: named=json.load(open(inv))["baseline"]["package_tree_sha256"]
except (OSError,ValueError,KeyError,TypeError): named=None
if named!=TREE: pinned.append("implementation/baseline-inventory.json names another tree: "+str(named))
print(json.dumps({"entries":len(m['files']),"mismatched":bad,"missing":missing,"unlisted_extra":extra,"tree_recomputed":tree,"tree_declared":m['package_tree_sha256'],"tree_ok":tree==m['package_tree_sha256'],"not_as_approved":pinned},indent=1))
lock=json.load(open(os.path.join(os.path.dirname(root),'baseline.lock.json')))
if lock['package_tree_sha256']!=tree or lock['version']!=m['version']: print('baseline.lock.json disagrees'); sys.exit(1)
sys.exit(1 if bad or missing or extra or pinned or tree!=m['package_tree_sha256'] else 0)
