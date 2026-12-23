"""A credential passes in its own field to its own recipient, and nowhere else. All values are made up."""
import base64
import logging

import pytest

from treatmind_security_engine.core import credentials as c
from treatmind_security_engine.core.credentials import CredentialMisplaced, check_request

V = "synthetic/Value+0123456789"
MISP = {"TREATMIND_MISP_API_KEY": V, "TREATMIND_MISP_URL": "https://misp.example/base"}


def basic(identity, secret):
    return "Basic " + base64.b64encode(f"{identity}:{secret}".encode()).decode()


ALLOWED = [
    ({"SHODAN_API_KEY": V}, "https://api.shodan.io/shodan/host/192.0.2.1?key=synthetic%2FValue%2B0123456789", {}),
    ({"CENSYS_API_SECRET": V, "CENSYS_API_ID": "identity-0001"}, "https://search.censys.io/api/v2/x", {"Authorization": basic("identity-0001", V)}),
    ({"TREATMIND_VIRUSTOTAL_API_KEY": V}, "https://www.virustotal.com/api/v3/files/x", {"x-apikey": V}),
    ({"TREATMIND_ABUSEIPDB_API_KEY": V}, "https://api.abuseipdb.com/api/v2/check", {"Key": V}),
    (MISP, "https://misp.example/base/attributes/restSearch", {"Authorization": V}),
    ({"TREATMIND_ELASTIC_API_KEY": V, "TREATMIND_ELASTIC_URL": "https://e.example"}, "https://e.example/x/_search", {"Authorization": "ApiKey " + V}),
    ({"TREATMIND_SPLUNK_API_KEY": V, "TREATMIND_SPLUNK_URL": "https://s.example"}, "https://s.example/services", {"Authorization": "Bearer " + V}),
    ({"ANTHROPIC_API_KEY": V}, "https://api.anthropic.com/v1/messages", {"x-api-key": V}),
    ({"ANTHROPIC_AUTH_TOKEN": V}, "https://api.anthropic.com/v1/messages", {"Authorization": "Bearer " + V}),
    ({"SOVEREIGNEG_API_KEY": V}, "https://backend.sovereigneg.com/v1/chat", {"Authorization": "Bearer " + V}),
]


@pytest.mark.parametrize("environment,url,headers", ALLOWED)
def test_a_proper_sign_in_passes_and_every_other_place_stops(environment, url, headers):
    check_request("GET", url, headers.items(), environment=environment)
    host = url.split("/")[2]
    encoded = base64.b64encode(V.encode()).decode()
    for method, other_url, other_headers, body in (
            ("GET", url.replace(host, "other.example"), headers, b""),                       # another recipient
            ("GET", url.replace("https://", "http://"), headers, b""),                       # not encrypted
            ("GET", url, {**headers, "X-Note": V}, b""), ("GET", url, {**headers, "X-Note": encoded}, b""),
            ("POST", url, headers, b'{"objective":"' + V.encode() + b'"}'), ("POST", url, headers, encoded.encode()),
            ("GET", "https://api.shodan.io/shodan/host/192.0.2.1?query=" + V, {}, b""), ("GET", f"https://{host}/{V}", {}, b"")):
        with pytest.raises(CredentialMisplaced) as error:
            check_request(method, other_url, other_headers.items(), body, environment=environment)
        assert V not in str(error.value) and any(name in str(error.value) for name in environment)


def test_credentials_without_a_recipient_go_nowhere():
    for name in ("TREATMIND_JWT_TOKEN", "TREATMIND_JOSE_KEY", "TREATMIND_TEST_PASSWORD", "TREATMIND_DASHBOARD_TOKEN", "TREATMIND_LDAP_PASSWORD"):
        with pytest.raises(CredentialMisplaced):
            check_request("GET", "https://192.0.2.1/", [("Authorization", "Bearer " + V)], environment={name: V})


def test_the_token_of_an_api_test_goes_only_to_its_host():
    options = {"environment": {"MY_TOKEN": V}, "token_variable": "MY_TOKEN", "token_host": "api.example"}
    check_request("GET", "https://api.example/x", [("Authorization", "Bearer " + V)], **options)
    for url in ("https://other.example/x", "http://api.example/x"):
        with pytest.raises(CredentialMisplaced):
            check_request("GET", url, [("Authorization", "Bearer " + V)], **options)


def test_one_value_under_two_names_may_go_where_either_may():
    environment = {"ANTHROPIC_API_KEY": V, "SOVEREIGNEG_API_KEY": V}
    check_request("GET", "https://api.anthropic.com/v1", [("x-api-key", V)], environment=environment)
    with pytest.raises(CredentialMisplaced):
        check_request("GET", "https://www.virustotal.com/", [("x-apikey", V)], environment=environment)


def test_short_values_are_not_compared():
    check_request("GET", "https://192.0.2.1/abc", [], environment={"TREATMIND_TEST_PASSWORD": "abc"})


@pytest.mark.parametrize("text", [
    "sk-ant-api03-" + "aB3" * 10, "ghp_" + "a1B2" * 9, "github_pat_" + "a1B2" * 9, "AKIA" + "A1B2" * 4, "xoxb-1234567890-abcdef", "glpat-" + "a1B2" * 5,
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl", "my secret is hunter2x", "password: hunter2x", "Bearer abcdefgh12345", "-----BEGIN RSA PRIVATE KEY-----",
    "https://user:password@host.example/", "https://host.example/?access_token=abcdef"])
def test_known_secret_formats_in_text(text):
    assert c.looks_secret(text)
    with pytest.raises(CredentialMisplaced):
        c.require_no_secret(text, "objective", {})


@pytest.mark.parametrize("text", ["Check the login page for weak password rules", "https://host.example/tokens/list?page=2", "192.0.2.0/24",
                                  "Assess the secret management of the staging host", "/evidence/keys/server.pem", "sk-short"])
def test_ordinary_text_passes(text):
    c.require_no_secret(text, "objective", {})


def test_results_and_logs_are_cleaned(monkeypatch, caplog):
    monkeypatch.setenv("SHODAN_API_KEY", V)
    c.protect_logs()
    value = c.scrub_value({"a": [f"x {V}", ("y", base64.b64encode(V.encode()).decode())], "n": 3})
    assert V not in str(value) and "[value of SHODAN_API_KEY]" in str(value) and value["n"] == 3
    with caplog.at_level(logging.DEBUG):
        for name in ("urllib3.connectionpool", "httpx", "openai._base_client", "anthropic", "aiohttp.client"):
            logging.getLogger(name).debug("GET %s", "https://api.shodan.io/x?key=" + c.quote(V, safe=""))
            try:
                raise RuntimeError("failed with " + V)
            except RuntimeError:
                logging.getLogger(name).exception("error")
    assert len(caplog.records) == 10 and V not in caplog.text and c.quote(V, safe="") not in caplog.text


@pytest.mark.parametrize("tool", ["shodan", "censys"])
def test_a_library_error_with_the_key_is_replaced_by_a_fixed_text(tool, monkeypatch):
    from treatmind_security_engine.scanners import reconnaissance
    from treatmind_security_engine.targets import IPAddressTarget
    library = pytest.importorskip(tool)
    for name in ("SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET"):
        monkeypatch.setenv(name, V)
    error = library.APIError("bad key " + V) if tool == "shodan" else RuntimeError("bad key " + V)

    def fail(*_, **__):
        raise error
    if tool == "shodan":
        monkeypatch.setattr(library.Shodan, "host", fail)
    else:
        import censys.search
        monkeypatch.setattr(censys.search, "CensysHosts", fail)
    scanner = next(item for item in vars(reconnaissance).values() if isinstance(item, type) and getattr(item, "name", None) == tool)()
    scanner.initialize(IPAddressTarget("192.0.2.1", "ip", ["192.0.2.1"]))
    assert V not in str(scanner.run_scan())
