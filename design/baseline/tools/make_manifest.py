"""Release manifest (draft.6): SHA-256 of every file in the package, tool versions, and the commands, exit statuses and logs of the runs
recorded in logs/runs.json. Run last, after every build step: python3 tools/make_manifest.py"""
import hashlib, json, os, platform, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {"archive", "__pycache__", ".hypothesis"}; SKIP_FILES = {"19-release-manifest.md", "release-manifest.json"}
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""): h.update(b)
    return h.hexdigest()
def ver(cmd):
    try: return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip().split("\n")[0]
    except Exception as e: return f"unavailable ({type(e).__name__})"
files = []
for d, ds, fs in os.walk(ROOT):
    ds[:] = sorted(x for x in ds if x not in SKIP_DIRS)
    for f in sorted(fs):
        rel = os.path.relpath(os.path.join(d, f), ROOT)
        if f in SKIP_FILES or f.endswith(".zip") or f.endswith(".pyc"): continue
        files.append({"path": rel, "bytes": os.path.getsize(os.path.join(d, f)), "sha256": sha(os.path.join(d, f))})
mods = {}
for m in ("yaml", "jsonschema", "hypothesis"):
    try: mods[m] = __import__(m).__version__
    except Exception as e: mods[m] = f"unavailable ({type(e).__name__})"
tools = {"python": platform.python_version(), **mods, "pandoc": ver(["pandoc", "--version"]), "chrome": ver(["google-chrome", "--version"]), "java": ver(["java", "-version"]) or "see stderr"}
runs = json.load(open(os.path.join(ROOT, "logs", "runs.json"))) if os.path.exists(os.path.join(ROOT, "logs", "runs.json")) else []
tree = hashlib.sha256("".join(f"{x['sha256']}  {x['path']}\n" for x in files).encode()).hexdigest()
man = {"version": "1.0.0-draft.6", "date": "2026-12-10", "package_tree_sha256": tree, "files": files, "tools": tools, "runs": runs}
json.dump(man, open(os.path.join(ROOT, "release-manifest.json"), "w"), indent=1)
L = ["---", 'title: "Release manifest"', "doc_id: ASMH-MANIFEST", "version: 1.0.0-draft.6", "date: 2026-12-10", "owner: Platform owner (Prateek)", "status: Draft for review (draft.6; release gates not yet passed)", "---", "",
     "# Release manifest (draft.6)", "", f"Package tree digest (SHA-256 over the sorted list of file digests and paths below): `{tree}`. The ZIP's own digest is given next to it in the delivery message, because a file cannot contain its own digest.", "",
     "## Runs on this exact package", "", "| Step | Command | Started (UTC) | Seconds | Exit status | Result line | Log |", "|---|---|---|---|---|---|---|"]
L += [f"| {r['step']} | `{r['command']}` | {r.get('started', '')} | {r.get('seconds', '')} | {r['exit']} | {r.get('summary', '').replace('|', '/')[:220]} | `{r.get('log', '')}` |" for r in runs]
L += ["", "## Tool versions", "", "| Tool | Version |", "|---|---|"] + [f"| {k} | {v} |" for k, v in tools.items()]
L += ["", f"## Files ({len(files)})", "", "| Path | Bytes | SHA-256 |", "|---|---|---|"] + [f"| {x['path']} | {x['bytes']} | `{x['sha256']}` |" for x in files]
open(os.path.join(ROOT, "19-release-manifest.md"), "w").write("\n".join(L) + "\n")
print("manifest:", len(files), "files, tree", tree)
