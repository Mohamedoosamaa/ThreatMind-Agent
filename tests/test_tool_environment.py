"""A tool's process and the programs it starts see their own keys only."""
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from _authorization import allowed
from treatmind_security_engine.core import credentials, tool_environment
from treatmind_security_engine.core.base_scanner import BaseScanner
from treatmind_security_engine.core.credentials import CREDENTIAL_VARIABLES
from treatmind_security_engine.core.isolation import ScannerDeadline, run_scan_isolated
from treatmind_security_engine.core.orchestrator import SecurityOrchestrator, _generous_deadline
from treatmind_security_engine.core.result import ExecutionStatus, ToolExecution
from treatmind_security_engine.core.run_guard import Limit, RunLimits
from treatmind_security_engine.core.tool_environment import FURTHER_NAMES_ENV, for_installer, for_own_scanner, for_tool, looks_secret, refused_names
from treatmind_security_engine.dependencies import environment as installer_environment
from treatmind_security_engine.registry.dependency_manifest import TOOLS
from treatmind_security_engine.scanners.blue_team import BLUE_TEAM_SCANNERS
from treatmind_security_engine.scanners.infrastructure import DockerScanner
from treatmind_security_engine.scanners.network import NmapScanner
from treatmind_security_engine.targets import DockerTarget, NetworkTarget

posix = pytest.mark.skipif(os.name != "posix", reason="starts a stand-in shell script")
# Secrets of other systems, which TreatMind does not know by name. The values are invented.
SECRETS = {
    "AWS_ACCESS_KEY_ID": "invented", "AWS_SECRET_ACCESS_KEY": "invented", "AWS_SESSION_TOKEN": "invented", "AZURE_CLIENT_SECRET": "invented",
    "GOOGLE_APPLICATION_CREDENTIALS": "/home/x/key.json", "GITHUB_TOKEN": "invented", "GH_PAT": "invented", "GITLAB_PRIVATE_TOKEN": "invented",
    "NPM_CONFIG__AUTH": "invented", "DATABASE_URL": "postgres://db.example/x", "DB_PASS": "invented", "PGPASSWORD": "invented",
    "MYSQL_PWD": "invented", "MONGODB_URI": "mongodb://db.example", "REDIS_URL": "redis://db.example", "SQL_CONNECTION_STRING": "invented",
    "SENTRY_DSN": "invented", "SLACK_WEBHOOK": "invented", "SIGNING_KEY": "invented", "APIKEY": "invented", "STRIPE_API_KEYS": "invented",
    "SESSION_COOKIE": "invented", "BC_API_KEY": "invented", "TREATMIND_API_TOKEN": "invented", "XDG_TOKEN": "invented", "SSH_KEY_PASSPHRASE": "invented",
    # harmless names, but the form of the value gives it away
    "BACKUP": "postgres://user:word@db.example/x", "PLAIN": "AKIA" + "ABCDEFGHIJKLMNOP", "TREATMIND_EXTRA": "ghp_" + "a1" * 18,
    "XDG_NOTE": "https://files.example/x?token=abcdef"}
FOREIGN = {**SECRETS, "MY_SETTING": "x"}
FULL = {**{name: f"value-of-{name.lower()}" for name in CREDENTIAL_VARIABLES}, **FOREIGN, "PATH": "/bin", "HOME": "/home/x", "LC_ALL": "C",
        "HTTPS_PROXY": "http://user:word@proxy.example:3128", "SSL_CERT_FILE": "/ca.pem", "TREATMIND_DNS_TIMEOUT": "3",
        "DOCKER_HOST": "tcp://127.0.0.1:2375", "SSH_AUTH_SOCK": "/run/agent"}
# Which tool may see which credential. Written out here on purpose, so that a change in the manifest is noticed.
EXPECTED = {
    "shodan": {"SHODAN_API_KEY"}, "censys": {"CENSYS_API_ID", "CENSYS_API_SECRET"}, "virustotal": {"TREATMIND_VIRUSTOTAL_API_KEY"},
    "abuseipdb": {"TREATMIND_ABUSEIPDB_API_KEY"}, "misp": {"TREATMIND_MISP_API_KEY"}, "elasticsearch": {"TREATMIND_ELASTIC_API_KEY"},
    "splunk": {"TREATMIND_SPLUNK_API_KEY"}, "pyjwt": {"TREATMIND_JWT_TOKEN", "TREATMIND_JWT_KEY"},
    "python-jose": {"TREATMIND_JOSE_TOKEN", "TREATMIND_JOSE_KEY"}, "ldap3": {"TREATMIND_LDAP_PASSWORD"},
    **{name: {"TREATMIND_PASSWORD_HASH", "TREATMIND_TEST_PASSWORD"} for name in ("passlib", "bcrypt", "argon2-cffi")}}


@pytest.fixture
def full(monkeypatch):
    for name, value in FULL.items():
        if name not in ("PATH", "HOME"):
            monkeypatch.setenv(name, value)
    monkeypatch.setattr(credentials, "_withheld", {})


# ---------------------------------------------------------------- the rule
@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_every_tool_sees_its_own_credentials_only(tool):
    seen = for_tool(tool, FULL)
    assert {name for name in seen if name in CREDENTIAL_VARIABLES} == EXPECTED.get(tool, set())
    assert not set(seen) & set(FOREIGN) and {"PATH", "HOME", "LC_ALL", "SSL_CERT_FILE", "TREATMIND_DNS_TIMEOUT"} <= set(seen)
    assert ("DOCKER_HOST" in seen) == ("SSH_AUTH_SOCK" in seen) == (tool == "docker")


def test_a_proxy_address_can_contain_a_sign_in_and_reaches_network_tools_only():
    assert for_tool("pip-audit", FULL)["HTTPS_PROXY"] == FULL["HTTPS_PROXY"]
    assert for_tool("pip-audit", {"https_proxy": "http://p:1", "no_proxy": "x"}) == {"https_proxy": "http://p:1", "no_proxy": "x"}
    assert "HTTPS_PROXY" not in for_tool("yara", FULL, network=False)


def test_a_beginning_never_brings_a_secret_along():
    assert set(for_tool("docker", {"DOCKER_CONFIG": "a", "DOCKER_AUTH_CONFIG": "b", "DOCKER_TOKEN": "c"})) == {"DOCKER_CONFIG"}


def test_the_operator_can_name_further_settings_but_never_a_secret():
    environment = {**FULL, FURTHER_NAMES_ENV: " my_setting ,, " + ",".join([*SECRETS, *CREDENTIAL_VARIABLES]).lower()}
    for tool in TOOLS:
        assert set(for_tool(tool, environment)) - set(for_tool(tool, FULL)) == {"MY_SETTING", FURTHER_NAMES_ENV}, tool
    assert set(refused_names(environment)) == {*SECRETS, *CREDENTIAL_VARIABLES} and refused_names({FURTHER_NAMES_ENV: "MY_SETTING"}) == ()


def test_the_command_line_says_which_names_are_refused_and_never_a_value(tmp_path):
    environment = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1]), "AWS_SECRET_ACCESS_KEY": "invented-value-1",
                   FURTHER_NAMES_ENV: "AWS_SECRET_ACCESS_KEY,MY_SETTING"}
    (tmp_path / "a.log").write_text("x")
    done = subprocess.run([sys.executable, "-m", "treatmind_security_engine.cli", "--target", "a.log", "--type", "log", "--scope", ".", "--no-questions",
                           "--audit-database", "a.db"], cwd=tmp_path, env=environment, capture_output=True, text=True, timeout=60)
    assert "AWS_SECRET_ACCESS_KEY looks like a secret and is not passed" in done.stderr
    assert "MY_SETTING" not in done.stderr and "invented-value-1" not in done.stdout + done.stderr


@pytest.mark.parametrize("name", sorted(SECRETS))
def test_secrets_are_recognized(name):
    assert looks_secret(name, SECRETS[name])


@pytest.mark.parametrize("name, value", [("PATH", "/bin"), ("PWD", "/x"), ("OLDPWD", "/x"), ("MONKEYPATCH", "1"), ("KEYBOARD", "de"), ("PYTHONHASHSEED", "0"),
                                         ("AUTHOR", "x"), ("PINNED", "1"), ("COMPASS", "n"), ("DOCS_URL", "https://docs.example/a?page=2"), ("TREATMIND_JWT_ISSUER", "me")])
def test_harmless_variables_are_not_mistaken_for_secrets(name, value):
    assert not looks_secret(name, value)


def test_every_setting_that_a_scanner_reads_reaches_some_tool():
    """A withheld setting would silently change a check, for example which issuer a token must have."""
    folder = Path(tool_environment.__file__).resolve().parents[1]
    names = {name for path in (*folder.glob("scanners/**/*.py"), *folder.glob("targets/*.py")) for name in
             re.findall(r"[\"'](TREATMIND_[A-Z0-9_]+)[\"']", path.read_text(encoding="utf-8"))}
    assert len(names) > 40
    environment = dict.fromkeys(names, "1")
    settings = {name for name in names if not looks_secret(name)}
    for tool in TOOLS:
        assert settings <= set(for_tool(tool, environment)), tool
    assert names == set().union(*(for_tool(tool, environment) for tool in TOOLS))


def test_names_are_compared_as_windows_does():
    windows = {"SystemRoot": "a", "ProgramFiles(x86)": "b", "PathExt": "c", "Path": "d", "UserProfile": "e", "Shodan_Api_Key": "s", "Secret": "t"}
    assert set(for_tool("nmap", windows)) == {"SystemRoot", "ProgramFiles(x86)", "PathExt", "Path", "UserProfile"}


def test_the_package_installer_sees_what_it_needs_and_no_secret(monkeypatch):
    index = "https://user:word@index.example/simple"
    wanted = {"PIP_INDEX_URL": index, "HTTPS_PROXY": FULL["HTTPS_PROXY"], "CFLAGS": "-O2", "PATH": os.environ["PATH"], "SYSTEMROOT": os.environ.get("SYSTEMROOT", "x")}
    environment = {**FULL, **wanted, "PIP_SOMETHING": "x", FURTHER_NAMES_ENV: "MY_SETTING"}
    assert not set(for_installer(environment)) & {*FOREIGN, *CREDENTIAL_VARIABLES, "PIP_SOMETHING", "DOCKER_HOST", "SSH_AUTH_SOCK", "TREATMIND_DNS_TIMEOUT"}
    look = [sys.executable, "-c", "import json,os; print(json.dumps(dict(os.environ)))"]
    seen = json.loads(installer_environment.run(look, env=environment).stdout)
    assert wanted.items() <= seen.items() and not set(seen) & {*FOREIGN, *CREDENTIAL_VARIABLES}
    # TreatMind itself in another environment needs the keys: for its status, and to give each tool its own.
    assert "SHODAN_API_KEY" in json.loads(installer_environment.run(look, env=environment, treatmind=True).stdout)


def test_only_treatmind_itself_gets_everything_from_the_installer():
    root = Path(__file__).resolve().parents[1]
    calls = [line for path in (*root.glob("treatmind_security_engine/dependencies/*.py"), *root.glob("tools/*.py"))
             for line in path.read_text(encoding="utf-8").splitlines() if "treatmind=True" in line]
    assert len(calls) == 2


# ---------------------------------------------------------------- the process of a scanner
class Looking(BaseScanner):
    """A scanner of the operator: it reports the names that it and a started program can see."""
    name = "looking"
    supported_target_types = {"network"}

    def run_scan(self):
        started = subprocess.run([sys.executable, "-c", "import json,os; print(json.dumps(list(os.environ)))"], capture_output=True, text=True)
        try:
            credentials.check_request("GET", "https://other.example/?q=" + FULL["SHODAN_API_KEY"], [])
            noticed = False
        except credentials.CredentialMisplaced:
            noticed = True
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, "ok", details={
            "own": list(os.environ), "program": json.loads(started.stdout), "noticed": noticed, "text": credentials.scrub(FULL["CENSYS_API_SECRET"])})


class LookingWithKey(Looking):
    needed_environment = ("SHODAN_API_KEY", "GITHUB_TOKEN")


def look(scanner, **options):
    scanner.initialize(NetworkTarget("127.0.0.1", "network", ["127.0.0.1"]))
    execution = run_scan_isolated(scanner, ScannerDeadline(30), **options)
    assert execution.status is ExecutionStatus.COMPLETED, execution.message
    return execution.details


@pytest.mark.parametrize("method", ["fork", "spawn"])
def test_a_scanner_of_the_operator_loses_secrets_and_keeps_its_other_variables(full, method):
    if method == "fork" and not hasattr(os, "fork"):
        pytest.skip("no fork here")
    before = dict(os.environ)
    details = look(Looking(), start_method=method)
    for names in (details["own"], details["program"]):
        assert not set(names) & {*CREDENTIAL_VARIABLES, *SECRETS} and {"MY_SETTING", "TREATMIND_DNS_TIMEOUT", "HTTPS_PROXY"} <= set(names)
    assert dict(os.environ) == before  # only the scanner's own process changed


def test_a_scanner_of_the_operator_can_name_the_secrets_it_needs(full):
    assert set(look(LookingWithKey())["program"]) & {*CREDENTIAL_VARIABLES, *SECRETS} == {"SHODAN_API_KEY", "GITHUB_TOKEN"}


def test_the_list_of_the_operator_cannot_give_a_secret_to_an_own_scanner_either():
    environment = {**FULL, FURTHER_NAMES_ENV: "AWS_SECRET_ACCESS_KEY"}
    assert "AWS_SECRET_ACCESS_KEY" not in for_own_scanner(environment)
    assert "HTTPS_PROXY" not in for_own_scanner(environment, network=False)


def test_a_subclass_of_a_reviewed_scanner_counts_as_own(full, monkeypatch):
    """Its code was not reviewed, so the name alone does not bring the key of that service."""
    removed = []
    monkeypatch.setattr(credentials, "withhold", lambda names: removed.extend(names))
    tool_environment.enter(type("Changed", (NmapScanner,), {"name": "shodan", "__module__": "my_program"})())
    assert "SHODAN_API_KEY" in removed and "MY_SETTING" not in removed


def test_the_key_of_another_service_is_still_noticed_and_removed_from_text(full):
    details = look(Looking())
    assert "SHODAN_API_KEY" not in details["own"] and details["noticed"]
    assert details["text"] == "[value of CENSYS_API_SECRET]"


@pytest.mark.parametrize("limits, proxy", [(None, True), (SimpleNamespace(kind=Limit.LIBRARY), True), (SimpleNamespace(kind=Limit.KERNEL), False)])
def test_the_api_token_variable_of_a_run_is_passed_on(full, monkeypatch, limits, proxy):
    removed = []
    monkeypatch.setattr(credentials, "withhold", lambda names: removed.extend(names))
    scanner = NmapScanner()
    scanner.target = SimpleNamespace(auth_env="TREATMIND_API_TOKEN")
    tool_environment.enter(scanner, network=limits is None or limits.kind is not Limit.KERNEL)
    assert "TREATMIND_API_TOKEN" not in removed and "GITHUB_TOKEN" in removed and ("HTTPS_PROXY" in removed) is not proxy


# ---------------------------------------------------------------- real programs
def stand_in(folder, name, answers="{}"):
    """A program that notes the names of its variables."""
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_text(f"#!{sys.executable}\nimport json, os, sys\n"
                    f"open({str(folder / 'seen')!r}, 'a').write(json.dumps([sys.argv[1:], sorted(os.environ)]) + '\\n')\n{answers}\n")
    path.chmod(0o755)
    return folder / "seen"


def seen_by(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


@posix
def test_docker_sees_its_own_settings_and_no_key_also_in_the_check_before(full, tmp_path, monkeypatch):
    monkeypatch.delenv("DOCKER_HOST")
    monkeypatch.setenv("DOCKER_CONTEXT", "default")
    seen = stand_in(tmp_path / "bin", "docker", "print('[]' if sys.argv[1] in ('context', 'inspect') else '{}')")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    orchestrator = SecurityOrchestrator(SimpleNamespace(compatible=lambda target: [DockerScanner()]), **allowed(tmp_path, standing=["docker.inspect_container"]))
    execution, = orchestrator.assess(DockerTarget("test", "docker", ["test"])).executions
    calls = seen_by(seen)
    assert {call[0][0] for call in calls} >= {"context", "info"}, execution.message
    for _, names in calls:
        assert not set(names) & (set(CREDENTIAL_VARIABLES) | set(FOREIGN)) and {"DOCKER_CONTEXT", "SSH_AUTH_SOCK"} <= set(names)
    assert execution.details["isolation"] and execution.details["timeout_enforced"]  # on the command line too


@posix
def test_nmap_started_by_its_library_sees_no_key(full, tmp_path, monkeypatch):
    pytest.importorskip("nmap")
    seen = stand_in(tmp_path / "bin", "nmap", "print('Nmap version 7.95 ( https://nmap.org )')")
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    scanner = NmapScanner()
    scanner.initialize(NetworkTarget("127.0.0.1", "network", ["127.0.0.1"]))
    run_scan_isolated(scanner, ScannerDeadline(30))
    calls = seen_by(seen)
    assert calls and all(not set(names) & (set(CREDENTIAL_VARIABLES) | set(FOREIGN)) for _, names in calls)


@posix
@pytest.mark.parametrize("tool", ["suricata", "lynis", "checkov", "pip-audit"])
def test_a_program_gets_no_foreign_key_even_without_a_process_of_its_own(full, tmp_path, monkeypatch, tool):
    """Where process isolation does not exist, the tool runs in the main process, which has all keys."""
    seen = stand_in(tmp_path / "bin", tool)
    monkeypatch.setenv("PATH", f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}")
    scanner = next(item for item in BLUE_TEAM_SCANNERS if item.name == tool)()
    scanner.run_program([tool, "--version"], timeout=30)
    (_, names), = seen_by(seen)
    assert not set(names) & (set(CREDENTIAL_VARIABLES) | set(FOREIGN)) and "PATH" in names and "SHODAN_API_KEY" in os.environ


# ---------------------------------------------------------------- time limits on the command line
def test_an_outer_limit_never_cuts_off_the_tools_own_limit():
    scanner = NmapScanner(timeout=1800)
    scanner.initialize(NetworkTarget("127.0.0.1", "network", ["127.0.0.1"]))
    assert _generous_deadline(scanner).timeout_seconds == 1860  # at least 30 s more than its own limit
    assert _generous_deadline(DockerScanner()).timeout_seconds == 120
