"""One list of everything in the repository that can start a paid model call, with the checks each start makes before its first one
(FR-CT-02, FR-IN-05, owner decisions 4, 12 and 21, CR-0098; avoid list kind 16). The list is found, not remembered: every place that names
a provider, its key or its SDK, uses what opens a model gateway (OPENERS, under whatever name it is imported) or starts the Claude command
line is either a start in PAID_STARTS or stands in NOT_A_START with its reason (V-YDD-04, V-XCC-07). All files that Git tracks are read,
Python by its syntax, anything else as text. Left out are: texts and records (TEXTS), the design's own tools, the retained candidates and the
governance records (RECORDS), and in test files the names of a provider and of the openers, which stand there with made-up keys and
answers; an SDK or the command line is found in a test file too.

What it does not show: that a check refuses (its own tests do), that a start obeys the refusal, or a condition that a check stands under
(`_drive` asks for the qualified verifier and the protected checks only of a run with an acceptance suite). Not found: a driver that puts a
name together from variables, reaches an opener by getattr or importlib, starts `claude` without -p or --print from a script, goes through a
program or proxy of another name or another provider than the two of tools/pipeline_baseline.py; a test that calls the provider itself by
its address; and a file that Git does not track."""
from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PROVIDER = ("api.anthropic.com", "anthropic-api-key", "openrouter.ai", "openrouter-api-key",
            "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "OPENROUTER_API_KEY")
SDK_TEXT = ("@anthropic-ai/", "anthropics/claude-code", "anthropics/anthropic-sdk")
SDK_MODULES = {"anthropic", "claude_agent_sdk", "claude_code_sdk", "openrouter"}
COMMAND = re.compile(r"""(?m)(?:^|[\s;&|(/'"`])claude["']?\s(?:[^\n;|&]*\s)?(?:-p|--print)\b""")
OPENERS = {"ModelGateway", "RoutedGateway", "GatewayConfig", "benchmark_gateway", "_real_model", "DEFAULT_KEY_FILE", "gateway_upstream",
           "UPSTREAMS", "PinnedHTTPS", "open_broker"}
TEXTS = (".md", ".txt", ".json", ".jsonl", ".log", ".pdf", ".csv", ".map", ".lock", ".whl", ".html", ".tla", ".diff")
RECORDS = ("design/", "candidates/", "governance/")

# (file, function): (the checks in any order, the call that opens the paid part)
PAID_STARTS = {
    ("tests/dev/kvm_real_model_trial.py", "_drive"): (
        {"require_gate_pass", "_governance_register", "owner_signed_policy", "owner_signed_protocol", "require_protected_runner",
         "require_product_vm", "require_qualified_verifier", "protected_prechecks"}, "drive_trial"),
    ("tests/dev/kvm_real_path_trial.py", "test_the_path_with_a_real_model"): ({"require_arguments"}, "_drive"),     # and all of _drive's
    ("tests/dev/kvm_real_paper_slice_body.py", "test_the_paper_slice_with_a_real_model"): ({"require_arguments"}, "_drive"),     # the same
    ("tests/dev/kvm_rm_research_slice.py", "test_the_research_to_code_slice"): (
        {"require_gate_pass", "refuse_recorded_suite", "_governance_register", "owner_signed_policy", "owner_signed_protocol", "require_protected_runner",
         "require_product_vm"}, "drive"),
    ("tests/dev/kvm_rm_slice2_t2.py", "test_the_paired_simdjson_extension_task"): (
        {"require_gate_pass", "refuse_recorded_suite", "_governance_register", "owner_signed_policy", "owner_signed_protocol", "require_protected_runner",
         "require_product_vm"}, "drive"),
    ("tests/dev/design_eval_model.py", "test_the_set_with_the_configured_model"): (
        {"paid_run", "owner_signed_protocol", "require_protected_runner"}, "paid_gateway"),
    ("tests/dev/kvm_explorer_model_run.py", "test_model_policy_explores_the_real_product_within_budget"): (
        {"owner_signed_run"}, "paid_gateway"),                               # public sample data only
    ("tests/dev/research_level1_run.py", "Model.opened"): ({"owner_signed_run"}, "paid_gateway"),
    ("tools/pi_smoke.py", "main"): ({"ledger_file_problem", "require_trusted", "require_gate_pass", "require_owner"}, "PiPlatform"),
    ("tools/bench_env.py", "trial"): (
        {"benchmark_reservation", "require_paid_identity", "require_replay_gate", "require_owner_signatures"}, "benchmark_gateway"),
    ("tools/pipeline_baseline.py", "VmExecutor.__init__"): (
        {"require_paid_identity", "require_replay_gate", "require_owner_signatures"}, "BaselineFolder")}
DEFINES = "defines or hands on what opens a gateway; calls nothing"
CONFIGURED = "serves the gateway or route that its caller composed"
NOT_A_START = {
    ("tests/dev/paid_gateway.py", "provider_key"): "where the key lies, for the starts below, which make their checks first",
    ("tests/dev/paid_gateway.py", "LaterBroker.__init__"): "asks at USD 0 whether the service would; the session opens with the first call of the start that made it, under its signed protocol",
    ("tests/dev/paid_gateway.py", "gateway"): "the route a start opens after its checks",
    ("asmh/adapters/pi/adapter.py", "model_provenance"): "says of a finished gateway where it forwards to",
    ("asmh/evals/arm_runner.py", ""): DEFINES,
    ("asmh/evals/arm_runner.py", "SharedControls.gateway"): CONFIGURED,
    ("asmh/evals/trial_resume.py", ""): DEFINES,
    ("asmh/evals/trial_resume.py", "key_file"): "where the key file lies, for the check that a trial cannot read it",
    ("asmh/sched/composition.py", ""): DEFINES,
    ("asmh/sched/composition.py", "ControlPlane.model_gateway_for"): CONFIGURED,
    ("asmh/security/api.py", ""): DEFINES,
    ("asmh/security/broker_zone.py", "BrokerService._open"): "the broker, which holds each run to its signed approval",
    ("asmh/security/broker_zone.py", "BrokerService._serve_https"): "the broker, which holds each run to its signed approval",
    ("asmh/security/gateway.py", "_network_object"): "finds what can reach a provider, for the refusal of an undeclared transport",
    ("asmh/security/gateway.py", "check_request"): DEFINES,
    ("asmh/security/gateway.py", "ModelGateway.__init__"): DEFINES,
    ("asmh/security/model_routes.py", ""): DEFINES,
    ("asmh/security/model_routes.py", "ModelRoute"): DEFINES,
    ("asmh/security/model_routes.py", "RoutedGateway.__post_init__"): DEFINES,
    ("asmh/security/model_routes.py", "RoutedGateway.serve"): CONFIGURED,
    ("asmh/security/model_routes.py", "ScriptedTransport.__init__"): "refuses the provider's transport",
    ("asmh/security/model_routes.py", "transport_paid"): "says whether a transport costs money",
    ("asmh/security/sandbox.py", "guest_environment"): "the guest's address of the gateway that its caller composed",
    ("asmh/security/sandbox.py", "BenchmarkEnvironment"): "the benchmark's address as part of its identity",
    ("asmh/security/secrets.py", ""): "the default place of the key file",
    ("asmh/security/secrets.py", "file_secret"): "reads the key for the gateway that its caller composed",
    ("tests/dev/cp21_arms_world.py", ""): "a scripted provider in this process",
    ("tests/dev/test_p2_allowed_skips.py", "test_no_other_key_and_no_builder_allows_a_skip"): "the name of a key's holder, which is refused; it runs nothing",
    ("tests/dev/cp21_trial_drive_drill.py", "plane"): "a scripted provider in this process",
    ("tests/dev/kvm_rm_research_slice.py", "baseline_controls"): "the baseline arm's route, composed by the start of the slice after its checks",
    ("tests/dev/cp21_arms_world.py", "World.__init__"): "a scripted provider in this process",
    ("tests/dev/paid_baseline_process.py", "main"): "a scripted provider in this process",
    ("tests/dev/zone_services.py", "deployment"): "test services with a made-up key",
    ("tests/dev/kvm_real_model_trial.py", "_real_model"): "the model route `_drive` composes, after its checks",
    ("tests/dev/kvm_real_model_trial.py", "protocol_probe"): "`_drive`'s first paid call, through the route it composed after its checks",
    ("tests/dev/protected_composition.py", "Broker._open"): "the broker, which holds each run to its signed approval",
    ("tests/dev/protected_composition.py", "require_zones"): "asks the broker what it would take (`look`); no call",
    ("tests/dev/protected_composition.py", "provider_key_places"): "the check that a trial can reach no key",
    ("tools/bench_env.py", ""): DEFINES,
    ("tools/bench_env.py", "boot"): "the isolation probe: a made-up model and key, no upstream",
    ("tools/bench_env.py", "benchmark_gateway"): "the gateway `trial` and the baseline open after their checks",
    ("tools/bench_env.py", "agent_vm_session"): CONFIGURED,
    ("tools/bench_env.py", "check_key"): "asks for the list of models, which is free, after require_paid_identity",
    ("tools/bench_env.py", "main"): "the command line: hands the key file's place to `trial` and `check_key`",
    ("tools/pi_smoke.py", "_tap"): "keeps the errors of the transport that `main` composed after its checks",
    ("tools/pipeline_baseline.py", ""): "the table of upstreams",
    ("tools/pipeline_baseline.py", "_Upstream.__init__"): "the transport of the executor whose __init__ made the checks",
    ("tools/pipeline_baseline.py", "main"): "the command line: hands the upstream's name to the executor, whose __init__ makes the checks",
    ("tools/pipeline_baseline.py", "VmExecutor._sample"): "one sample of the executor whose __init__ made the checks",
    ("tools/pipeline_baseline.py", "regrade"): "grades stored answers again, no model",
    ("tools/scan_retained_snapshots.py", ""): "looks for a key in old snapshots",
    ("tools/setup_zones.py", "document"): "the owner's setup of the broker, which holds each run to its signed approval"}
# files that are no Python: the key file or the provider in them, and why that is no start of its own
SCRIPTS = {".github/workflows/pi-smoke.yml": "runs tools/pi_smoke.py", ".github/workflows/real-model-trial.yml": "runs tests/dev/kvm_real_*.py"}


def functions(tree: ast.Module):
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            for m in node.body:
                if isinstance(m, ast.FunctionDef):
                    yield f"{node.name}.{m.name}", m
        elif isinstance(node, ast.FunctionDef):
            yield node.name, node


def places(node: ast.AST, name: str = "", function: bool = False):
    """Every node of a file with the class and function it stands in; what lies deeper than a function belongs to that function."""
    for c in ast.iter_child_nodes(node):
        inner, inside = name, function
        if isinstance(c, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and not function:
            inner, inside = f"{name}.{c.name}".strip("."), not isinstance(c, ast.ClassDef)
        yield inner, c
        yield from places(c, inner, inside)


def _names_it(n: ast.AST, opened: set[str], test_file: bool) -> bool:
    if isinstance(n, ast.Constant) and isinstance(n.value, (str, bytes)):
        text = n.value if isinstance(n.value, str) else n.value.decode(errors="replace")
        return any(w in text for w in (SDK_TEXT if test_file else SDK_TEXT + PROVIDER)) or COMMAND.search(text) is not None
    if isinstance(n, ast.JoinedStr):
        return COMMAND.search("".join(str(e.value) if isinstance(e, ast.Constant) else "x" for e in n.values)) is not None
    if isinstance(n, (ast.List, ast.Tuple)) or isinstance(n, ast.Call) and len(n.args) > 1 and not isinstance(n.args[1], (ast.List, ast.Tuple)):
        words = [str(e.value) if isinstance(e, ast.Constant) else "-" for e in (n.args if isinstance(n, ast.Call) else n.elts)]          # "-": only the running program knows it
        at = next((i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] == "claude"), None)
        return at is not None and (len(words) == 1 or any(w.startswith("-") for w in words[at + 1:]))      # else a list of names
    if isinstance(n, ast.Import) and any(a.name.split(".")[0] in SDK_MODULES for a in n.names) \
            or isinstance(n, ast.ImportFrom) and not n.level and (n.module or "").split(".")[0] in SDK_MODULES:
        return True
    return not test_file and (isinstance(n, ast.Attribute) and n.attr in OPENERS or isinstance(n, ast.Name) and n.id in opened
                              or isinstance(n, ast.alias) and n.name.rsplit(".", 1)[-1] in OPENERS)


def python_places(source: str, test_file: bool = False) -> set[str]:
    nodes = list(places(ast.parse(source)))
    docs = {id(n.value) for _, n in nodes if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}
    opened = OPENERS | {n.asname for _, n in nodes if isinstance(n, ast.alias) and n.asname and n.name.rsplit(".", 1)[-1] in OPENERS}
    return {name for name, n in nodes if id(n) not in docs and _names_it(n, opened, test_file)}


def starts_in_text(text: str) -> bool:
    return any(w in text for w in PROVIDER + SDK_TEXT) or COMMAND.search(re.sub(r"\\\n\s*", " ", text)) is not None


def tracked() -> list[Path]:
    """Every file of this checkout that may hold code, this one aside."""
    out = subprocess.run(["git", "-c", f"safe.directory={ROOT}", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True, text=True).stdout
    return [p for f in out.split("\0") if f and not f.startswith(RECORDS) and not f.endswith(TEXTS)
            for p in [ROOT / f] if p.is_file() and not p.is_symlink() and p != Path(__file__).resolve()]


def is_python(path: Path) -> bool:
    return path.suffix == ".py" or not path.suffix and path.read_bytes()[:80].split(b"\n")[0].startswith(b"#!") \
        and b"python" in path.read_bytes()[:80].split(b"\n")[0]


def namers() -> tuple[set[tuple[str, str]], set[str]]:
    """The places of Python files, and the other files."""
    found, scripts = set(), set()
    for path in tracked():
        name = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        if is_python(path):
            found |= {(name, place) for place in python_places(text, name.startswith("tests/") and path.name.startswith("test_"))}
        elif starts_in_text(text):
            scripts.add(name)
    return found, scripts


def missing_or_late(source: str, function: str, checks: set[str], opens: str) -> list[str]:
    body = dict(functions(ast.parse(source)))[function]
    calls: dict[str, int] = {}
    for n in ast.walk(body):
        if isinstance(n, ast.Call):
            name = getattr(n.func, "attr", getattr(n.func, "id", ""))
            for used in (name, *(getattr(a, "id", getattr(a, "attr", "")) for a in n.args)):     # a check is called, or handed to who calls it
                calls[used] = min(calls.get(used, n.lineno), n.lineno)
    return sorted(c for c in checks if calls.get(c, 10**9) >= calls[opens])


def test_whoever_names_the_provider_is_a_known_start_or_has_a_reason():
    (found, scripts), known = namers(), set(PAID_STARTS) | set(NOT_A_START)
    assert found - known == set(), "a new paid start needs its checks in PAID_STARTS, anything else a reason in NOT_A_START"
    stale = {k for k in NOT_A_START if k not in found}
    assert stale == set(), stale
    assert scripts == set(SCRIPTS), "a script or workflow that names the provider or its key file needs a reason in SCRIPTS"
    users = {p.relative_to(ROOT).as_posix() for p in (ROOT / "tests/dev").glob("*.py") if p.name != Path(__file__).name
             and any(isinstance(n, ast.Call) and getattr(n.func, "id", getattr(n.func, "attr", "")) == "_real_model"
                     for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))))}
    assert {u for u in users if not u.startswith("tests/dev/test_")} == {
        "tests/dev/kvm_real_model_trial.py", "tests/dev/kvm_rm_research_slice.py", "tests/dev/kvm_rm_slice2_t2.py", "tests/dev/cp21_trial_drive_drill.py"}


@pytest.mark.parametrize("driver", [
    "def go():\n    call('https://api.anthropic.com')",
    "class A:\n    HOST = 'api.anthropic.com'",
    "class A:\n    async def go(self):\n        call(b'api.anthropic.com')",
    "from asmh.security.api import ModelGateway as G\ndef go(env):\n    G(env.up)",
    "from asmh.security.secrets import DEFAULT_KEY_FILE as K\ndef go():\n    open(K)",
    "import tools.bench_env as B\ndef go():\n    B.benchmark_gateway()",
    "def go(env):\n    serve(env.gateway_upstream)",
    "def go():\n    subprocess.run(['/usr/bin/claude', '-p', 'hi'])",
    "def go():\n    os.environ['ANTHROPIC_API_KEY']", "def go():\n    env = {'ANTHROPIC_BASE_URL': url}",
    "def go():\n    call('https://openrouter.ai/api/v1/messages')", "def go():\n    open('/home/x/.config/asmh/openrouter-api-key')",
    "from tools.pipeline_baseline import UPSTREAMS\ndef go():\n    call(UPSTREAMS['openrouter'])",
    "from asmh.security.api import PinnedHTTPS as P\ndef go():\n    P('h', 443, x)", "def go():\n    broker_zone.open_broker(doc)"])
def test_a_new_paid_driver_is_found_in_every_ordinary_form(driver):
    assert python_places(driver), driver


@pytest.mark.parametrize("driver", [
    "from anthropic import Anthropic", "import anthropic", "import anthropic.types as t", "from claude_agent_sdk import query",
    "def go():\n    subprocess.run('claude -p hi', shell=True)", "def go():\n    subprocess.run(['sh', '-c', 'cd x && claude --model m -p hi'])",
    "def go():\n    subprocess.run(['timeout', '60', 'claude', '-p', 'hi'])", "def go(a):\n    subprocess.run(['claude', *a])",
    "async def go():\n    await asyncio.create_subprocess_exec('claude', '-p', 'hi')", "def go(m):\n    os.system(f'claude --model {m} -p hi')",
    "def go():\n    subprocess.run(['npx', '@anthropic-ai/claude-code', '-p', 'hi'])",
    "def go():\n    os.execlp('claude', 'claude', '-p', 'hi')", "def go():\n    asyncio.create_subprocess_exec('claude', '-p', 'hi')",
    "os.execlp('claude', 'claude', '-p', 'hi')"])
def test_the_sdk_and_the_command_line_are_found_in_a_test_file_too(driver):
    assert python_places(driver, test_file=True), driver


@pytest.mark.parametrize("words", ["NAMES = ('builder', 'claude')", "from .anthropic import x", "BRANCH = 'claude/cp33-exit'",
                                   "TEXT = 'Claude can use -p here'"])
def test_a_name_alone_is_no_start(words):
    assert not python_places(words)


def test_every_tracked_file_that_can_hold_code_is_looked_at():
    seen = {p.relative_to(ROOT).as_posix() for p in tracked()}
    assert {"tools/host/asmh-bench-net", "evals/runner-image/Dockerfile", ".github/workflows/ci.yml", "tests/dev/conftest.py",
            "asmh_devtools/__init__.py"} <= seen
    assert {f.split("/")[0] for f in seen if "/" in f} >= {"asmh", "asmh_devtools", "evals", "tools", "tests", ".github"}


@pytest.mark.parametrize("text,found", [
    ("curl https://api.anthropic.com/v1/messages", True), ("cat ~/.config/asmh/anthropic-api-key", True), ("x=1; claude -p 'hi'", True),
    ("claude --model x -p 'hi'", True), ("timeout 60 claude --print hi", True),
    ("claude --model m \\\n  -p 'hi'", True), ('"$HOME/bin/claude" -p hi', True), ("npx @anthropic-ai/claude-code", True),
    ("uses: anthropics/claude-code-action@v1", True), ("import Anthropic from '@anthropic-ai/sdk'", True), ("env: ANTHROPIC_API_KEY", True),
    ("curl https://openrouter.ai/api", True), ("git checkout claude/cp33-exit", False), ("git log claude/x -p", False)])
def test_a_script_or_workflow_that_calls_the_provider_is_found(text, found):
    assert starts_in_text(text) is found


@pytest.mark.parametrize("start", PAID_STARTS, ids=lambda s: s[0].rsplit("/", 1)[-1])
def test_every_paid_start_makes_all_its_checks_before_its_first_call(start):
    (file, function), (checks, opens) = start, PAID_STARTS[start]
    source = (ROOT / file).read_text(encoding="utf-8")
    assert missing_or_late(source, function, checks, opens) == []
    lines = source.splitlines()
    for check in sorted(checks):                                # the test's own control: without the check it fails
        without = "\n".join(re.sub(rf"\b{check}\b", "print", line) if "def " not in line else line for line in lines)
        assert missing_or_late(without, function, checks, opens) == [check]
