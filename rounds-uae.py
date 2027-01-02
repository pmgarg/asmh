"""The signing rounds of a protected run, on the paid computer: waits for what the run needs, writes NAME-sign-N.json, waits for NAME-answers-N.json, hands it on.
Uses no key and signs nothing. usage: python3 rounds-uae.py NAME RESERVATION PHASE2-COMMIT (NAME: free or e07, the beginning of the files' names)"""
import hashlib, json, os, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

NAME, RES, TOOL = sys.argv[1:4]
H = Path.home()
OWNER = Path(os.environ.get("R_OWNER", H / "asmh-owner"))
X = Path(os.environ.get("R_EXCHANGE", H / "asmh-exchange"))
STATE = Path(os.environ.get("R_STATE", "/srv/asmh/data/run-state/" + hashlib.sha256(RES.encode()).hexdigest()[:6]))
REVIEWS = Path(os.environ.get("R_REVIEWS", H / "asmh-source-reviews"))
PY = os.environ.get("R_PYTHON", "uv run --frozen python").split()
GIVE = os.environ.get("R_GIVE", "sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_acceptance").split()
API = os.environ.get("R_API", "https://api.github.com/repos/pmgarg/asmh/actions/workflows/real-model-trial.yml/runs?per_page=1")
KEEP = X / ("rounds-" + STATE.name)
KEEP.mkdir(mode=0o700, parents=True, exist_ok=True)
seen = {"at": 0.0, "run": None, "status": None}


def put_away(folder):
    """The signing files of earlier runs have the same names: they go into a folder of their own. A file of this run is younger than six hours."""
    for p in [*folder.glob(f"{NAME}-sign-*.json"), *folder.glob(f"{NAME}-answers-*.json")]:
        if time.time() - p.stat().st_mtime > 6 * 3600:
            old = folder / "earlier-runs"
            old.mkdir(mode=0o700, exist_ok=True)
            os.replace(p, old / f"{int(p.stat().st_mtime)}-{p.name}")
            print(f"put away: {p.name} of an earlier run", flush=True)


def last_number():
    """The highest number a question ever had here, over all runs: the next one is higher, so no file of an earlier run has its name."""
    used = [*X.glob("rounds-*/sign-*.json"), *X.glob("*-sign-*.json"), *X.glob("*-answers-*.json"), *X.glob("earlier-runs/*-sign-*.json"), *X.glob("earlier-runs/*-answers-*.json")]
    return max([0, *(int(t) for p in used if (t := p.stem.rpartition("-")[2]).isdigit())])


def say(text): print(time.strftime("%H:%M:%S"), text, flush=True)


def newest():
    """The newest run of the trial's workflow and its status; asked at most every two minutes."""
    if time.time() - seen["at"] > 120:
        seen["at"] = time.time()
        try:
            with urllib.request.urlopen(API, timeout=20) as r:
                (run,) = json.load(r)["workflow_runs"][:1]
            seen.update(run=str(run["id"]), status=run["status"])
        except (OSError, ValueError, KeyError) as e:
            say(f"GitHub does not answer now ({type(e).__name__}); trying again")
    return seen["run"]


def tool(*args):
    return subprocess.run([*PY, "tools/owner_round.py", *map(str, args)], cwd=OWNER, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def wait_for(path):
    while True:
        try:
            json.loads(path.read_text())
            return
        except (OSError, ValueError):
            time.sleep(3)


def reviews(run):
    """The folder of the source reviews: a continued run keeps the one of its first part."""
    first = stop.read_text() if stop.is_file() else run
    return next((d for d in (REVIEWS / f"run-{first}", REVIEWS / f"run-{run}") if d.is_dir()), REVIEWS / f"run-{run}")


def record(item): return json.dumps(item, sort_keys=True)       # with "refused_before" once the run refused an answer: then it is asked again


def refused(text): return "the run refused it" in text


def git(*args): return subprocess.run(["git", "-C", OWNER, *args], check=True, capture_output=True, text=True).stdout


register = KEEP / "register.json"
if "R_OWNER" not in os.environ:
    if not OWNER.exists():
        subprocess.run(["git", "clone", "-q", "https://github.com/pmgarg/asmh", str(OWNER)], check=True)
    git("fetch", "-q", "origin", TOOL)
    git("checkout", "-q", "--detach", TOOL)
git("fetch", "-q", "origin", "+refs/heads/governance/phase1-controls:refs/remotes/origin/governance/phase1-controls") if "R_OWNER" not in os.environ else None
if "R_REGISTER" in os.environ:
    register.write_text(Path(os.environ["R_REGISTER"]).read_text())
else:
    register.write_text(git("show", "origin/governance/phase1-controls:governance/reviewers/register.json"))
ready = tool("collect", "--help")
if ready.returncode:
    sys.exit("NOT READY, send me this:\n" + ready.stdout[-3000:])
put_away(X)
say("PAID COMPUTER READY. Leave this window open until I say that the run is over.")

stop, told = KEEP / "first-run", None
given_before = set()
while True:
    run = newest()
    if run is None:
        time.sleep(20)
        continue
    n = 1 + last_number()
    bundle, to_mac, back = KEEP / f"sign-{n}.json", X / f"{NAME}-sign-{n}.json", X / f"{NAME}-answers-{n}.json"
    where = ("--state", STATE, "--reviews", reviews(run), "--runner", "DESKTOP-OTPPC3L")
    got = tool("collect", *where, "--out", bundle, "--wait-minutes", 1) if STATE.is_dir() else None
    if got is None or got.returncode:
        text = "the run has not begun yet" if got is None else got.stdout.strip().splitlines()[-1]
        text = "Nothing to sign now. The run goes on by itself." if "needs no signature now" in text else text
        if text != told:
            say(text)
            told = text
        time.sleep(20 if got is None else 5)
        continue
    items = json.loads(bundle.read_text())["items"]
    if given_before and all(record(i) in given_before for i in items):       # the service has these answers and the run did not refuse them: it is only busy
        bundle.unlink()
        if told != "busy":
            say("The run has not read your QA answers yet: it is busy with its tests. Nothing to do for you now.")
            told = "busy"
        time.sleep(20)
        continue
    told = None
    kinds = {i["kind"] for i in items}
    if "data-admission" in kinds:
        if not stop.is_file():                                # this is the first part; one that ended without this signature is not repeated, but continued
            stop.write_text(run)
    elif NAME == "free" and stop.is_file() and stop.read_text() == run and seen["status"] != "completed":       # only the free run stops on purpose: what comes next in its first part stays open
        bundle.unlink()
        say("The next request stays open ON PURPOSE: the run stops by itself in about ten minutes. Nothing to do for you now.")
        while newest() == run and seen["status"] != "completed":
            time.sleep(20)
        say("The first part has ended in order. What it left open can be signed now, in the pause.")
        continue
    back.unlink(missing_ok=True)                              # no answer can be older than its question
    to_mac.write_bytes(bundle.read_bytes())
    say(f"ROUND {n}\n{got.stdout.strip()}\n>>> TeamViewer: copy {NAME}-sign-{n}.json from this computer's Downloads to the Mac's. {NAME}-answers-{n}.json comes back the same way.")
    wait_for(back)
    answers = json.loads(back.read_text())
    manifests = [v for k, v in answers["answers"].items() if k.startswith("qa-manifest/")]
    for one in manifests:                                     # the private checks go to the verification service, not to the run
        fd, name = tempfile.mkstemp(dir=KEEP, suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(one, f)
        say("The QA answers go to the verification service. It may ask for your Ubuntu password.")
        try:
            given = subprocess.run([*GIVE, name], cwd="/")
        finally:
            os.unlink(name)
        if given.returncode:
            say("NOT TAKEN by the verification service. Send me the lines above.")
    done = tool("deliver", "--bundle", bundle, "--answers", back, *where, "--register", register)
    say("\n".join(line for line in done.stdout.strip().splitlines() if not line.startswith("YOUR TURN")))       # that step was done above
    if done.returncode:
        say("The verification service has your answers; the run reads them later." if manifests and "has not read it" in done.stdout else
            "NOT ALL DELIVERED. Send me the lines above; the same question comes again by itself.")
    if manifests and not given.returncode and not refused(done.stdout):
        given_before.update(record(i) for i in items if i["kind"] == "qa-manifest")
    if manifests:
        back.unlink()                                         # it may still hold private checks
    to_mac.unlink(missing_ok=True)
    time.sleep(10)
