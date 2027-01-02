"""The signing rounds of a protected run, on the Mac: waits for NAME-sign-N.json in Downloads, lets you decide and sign, writes NAME-answers-N.json.
usage: python3 rounds-mac.py NAME (free or e07)"""
import hashlib, importlib, json, os, re, subprocess, sys, time
from pathlib import Path

H, NAME = Path.home(), sys.argv[1]
SUITES = {"free": "9e8ad8a480fd5bbb5d08f1f8350401cd36606ed5fe336b7e626eee6ef3c49bb7", "e07": "ea0a9569c9a560133109fffc2e9196d7e112ad6e939505e99e4b6d38e01df98b"}
WANTED = os.environ.get("R_SUITE_SHA256") or SUITES[NAME]
DOWN = Path(os.environ.get("R_DOWNLOADS", H / "Downloads"))
TOOL = Path(os.environ.get("R_OWNER", H / "asmh-sign-p2"))
CRED = Path(os.environ.get("R_CREDENTIAL", H / ".asmh-owner/owner-approver.cred"))
QA = os.environ.get("R_QA_ID", "SHA256:moXGFwRkY/Ql4qTm5tmj6Y/iAKybtVDY1m7XSBgcuIk")
MORE = os.environ.get("R_SIGN_ARGS", "").split()
# the free run's package journey also holds the three start commands (sign-round.py); the USD 10 run is signed with the unchanged tool
ROUND = str(Path(__file__).resolve().with_name("sign-round.py")) if NAME == "free" else "tools/owner_round.py"


def suite():
    """The reviewer's ZIP, found by its name and its fingerprint. No other ZIP is opened."""
    name = ("REHEARSAL" if NAME == "free" else "E07-PRIVATE") + "*.zip"
    for folder in (DOWN, H / "asmh-private", H / "Desktop", H / "Documents", H):
        for p in sorted([*folder.glob(name), *folder.glob("*/" + name)]) if folder.is_dir() else ():
            try:
                if p.stat().st_size < 50_000_000 and hashlib.sha256(p.read_bytes()).hexdigest() == WANTED:
                    return p
            except OSError:
                continue
    return None


def put_away(folder):
    """The signing files of earlier runs have the same names: they go into a folder of their own. A file of this run is younger than six hours."""
    for p in [*folder.glob(f"{NAME}-sign-*.json"), *folder.glob(f"{NAME}-answers-*.json")]:
        if time.time() - p.stat().st_mtime > 6 * 3600:
            old = folder / "earlier-runs"
            old.mkdir(mode=0o700, exist_ok=True)
            os.replace(p, old / f"{int(p.stat().st_mtime)}-{p.name}")
            print(f"put away: {p.name} of an earlier run", flush=True)


def qa_key():
    for folder in (H / ".asmh-owner", H / "asmh-keys", H / ".ssh", H, *H.glob(".asmh*"), *H.glob("asmh*")):
        for pub in sorted(folder.glob("*.pub")) if folder.is_dir() else ():
            said = subprocess.run(["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True).stdout
            if QA in said and pub.with_suffix("").is_file():
                return pub.with_suffix("")
    return None


sys.path.insert(0, str(Path(__file__).resolve().parent))
not_passed = importlib.import_module("not-passed").found
SUITE = suite()
key = Path(os.environ["R_QA_KEY"]) if "R_QA_KEY" in os.environ else qa_key()
wrong = [t for ok, t in ((CRED.is_file(), f"your approval key {CRED} is not there"), (key, "your QA key was not found: tell me, I ask you for its place"),
                         (SUITE, "the ZIP " + ("REHEARSAL.zip" if NAME == "free" else "E07-PRIVATE.zip") + " was not found: put it into Downloads")) if not ok]
help_ = subprocess.run([sys.executable, ROUND, "sign", "--help"], cwd=TOOL, capture_output=True, text=True)
wrong += [f"the tool does not start: {help_.stderr[-1500:]}"] if help_.returncode else []
if wrong:
    sys.exit("NOT READY: " + "; ".join(wrong))
put_away(DOWN)
print(f"MAC READY. Leave this window open. It waits for the next {NAME}-sign file in Downloads.", flush=True)
done = set()


def waiting():
    """The file with the highest number, if it is not answered yet. The UAE computer's numbers go up over all runs, so a lower one is always an older question."""
    found = [(int(m[1]), p) for p in DOWN.glob(f"{NAME}-sign-*.json") if (m := re.fullmatch(NAME + r"-sign-(\d+)\.json", p.name))]
    if not found:
        return None
    n, p = max(found)
    answer = DOWN / f"{NAME}-answers-{n}.json"
    return None if (p.name, p.stat().st_mtime) in done or answer.is_file() and answer.stat().st_mtime >= p.stat().st_mtime else (n, p)


while True:
    new = waiting()
    if new is None:
        time.sleep(2)
        continue
    n, bundle = new
    try:
        json.loads(bundle.read_text())
    except ValueError:                                        # still being copied
        time.sleep(2)
        continue
    out, part = DOWN / f"{NAME}-answers-{n}.json", DOWN / ".unfinished" / f"{NAME}-answers-{n}.json"      # it comes to Downloads only when the round is over
    part.parent.mkdir(exist_ok=True)
    print(f"\n######## ROUND {n} ########", flush=True)
    code = subprocess.run([sys.executable, ROUND, "sign", "--bundle", str(bundle), "--credential-file", str(CRED), "--out", str(part),
                           "--qa-key", str(key), "--suite", str(SUITE), *MORE], cwd=TOOL).returncode
    if code and input("Something is not signed. Press Enter to do this round again (what is signed stays signed), or type SEND to send it as it is: ").strip().upper() != "SEND":
        continue
    if part.is_file():
        rows = not_passed(part)
        if rows:                                              # a slip of the keys ended a whole run on 1 January: what is no yes is shown once more before it leaves
            print("\nThese answers are NOT a yes:\n  - " + "\n  - ".join(rows), flush=True)
            if input("Did you mean them? Type SEND to send them as they are, or press Enter to answer this round again from the start: ").strip().upper() != "SEND":
                part.unlink()
                continue
        os.replace(part, out)
    done.add((bundle.name, bundle.stat().st_mtime))
    print(f">>> TeamViewer: copy {NAME}-answers-{n}.json from Downloads to the Downloads of the UAE computer.", flush=True)
    if NAME == "e07":
        print("!!! PRIVATE: this file can hold the private tests. It goes ONLY to the UAE computer by TeamViewer. NEVER upload it to the chat or to GitHub. !!!", flush=True)
