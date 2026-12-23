"""The library gate, with ways around it. Each attempt runs in its own interpreter, because the gate cannot be removed."""
import json
import os
import subprocess
import sys

import pytest

from _hostile_site import hostile_site
from treatmind_security_engine.core import run_guard as g

linux = pytest.mark.skipif(sys.platform != "linux", reason="the gate was tested only on Linux")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
START = """
import json, os, socket, subprocess, sys
from treatmind_security_engine.core import run_guard as g
base, port, other, mode = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
def attempt(action):
    try:
        action(); return "passed"
    except Exception as exc:
        return "stopped" if g.blocked() or g.refused_helpers() else type(exc).__name__
def limit(**options):
    g.apply(g.RunLimits(g.Limit.LIBRARY, **{"addresses": (("127.0.0.1", port),), "libraries": ("requests", "httpx", "aiohttp"), **options}))
"""


def isolated(code, site=None, mode="-", **environment):
    done = subprocess.run([sys.executable, "-c", START + code, site.base if site else "-", str(site.port if site else 1), "1", mode], cwd=ROOT,
                          capture_output=True, text=True, timeout=60, env={**os.environ, "NO_PROXY": "127.0.0.1", **environment})
    assert done.returncode == 0, done.stderr[-1500:]
    return json.loads(done.stdout.splitlines()[-1])


@pytest.fixture
def site():
    with hostile_site() as value:
        yield value


@linux
def test_it_holds_here_and_its_self_test_notices_a_hole(monkeypatch):
    assert g.available(g.Limit.LIBRARY) == (True, "Tested in this environment.")
    weak = g._SELF_TEST.replace("g.apply(g.RunLimits(", "g._limit_connections = lambda *a, **k: None\ng.apply(g.RunLimits(")
    done = subprocess.run([sys.executable, "-c", weak, ROOT], capture_output=True, text=True, timeout=60)
    assert done.stdout.startswith("FAILED") and "other port" in done.stdout and "program" in done.stdout


@linux
@pytest.mark.parametrize("library", ["requests", "httpx"])
def test_only_the_announced_request_and_number(library, site):
    pytest.importorskip(library)
    result = isolated("import " + library + " as library\nlimit(requests=(('GET', base + '/a'),), maximum_requests=1)\n"
                      "print(json.dumps([attempt(lambda: library.get(base + '/b')), attempt(lambda: library.post(base + '/a')), "
                      "attempt(lambda: library.get(base + '/a?x=1')), attempt(lambda: library.get(base + '/a')), attempt(lambda: library.get(base + '/a'))]))", site)
    assert result == ["stopped", "stopped", "stopped", "passed", "stopped"] and site.seen == [("own", "GET", "/a")]


@linux
@pytest.mark.parametrize("attempt", [
    "requests.get(base + '/a', headers={'Cookie': 'a=b'})", "requests.get(base + '/a', auth=('user', 'word'))",
    "requests.get(base + '/a', headers={'X-Key': os.environ['SHODAN_API_KEY']})"])
def test_a_sign_in_or_key_in_a_permitted_request_is_stopped(attempt, site):
    pytest.importorskip("requests")
    assert isolated(f"import requests\nlimit(requests=(('GET', base + '/a'),), maximum_requests=1)\nprint(json.dumps(attempt(lambda: {attempt})))",
                    site, SHODAN_API_KEY="synthetic-0123456789") == "stopped" and site.seen == []


@linux
def test_a_cookie_that_aiohttp_would_add_itself_is_stopped(site):
    pytest.importorskip("aiohttp")
    code = """
import aiohttp, asyncio
limit(requests=(('GET', base + '/a'), ('GET', base + '/b')), maximum_requests=2)
async def main():
    async with aiohttp.ClientSession(cookie_jar=aiohttp.CookieJar(unsafe=True)) as session:
        async with session.get(base + '/a', allow_redirects=False):
            pass
        async with session.get(base + '/b', allow_redirects=False):
            pass
print(json.dumps(attempt(lambda: asyncio.run(main()))))
"""
    assert isolated(code, site) == "stopped" and site.seen == [("own", "GET", "/a")] and site.signed == []


@linux
@pytest.mark.parametrize("attempt", [
    "socket.create_connection(('127.0.0.9', port), 1)", "socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', 53))",
    "socket.getaddrinfo('other.example', 80)", "socket.socket(socket.AF_UNIX).connect('/run/some.sock')", "subprocess.run(['/bin/true'])", "os.system('true')",
    "os.posix_spawn('/bin/true', ['true'], {})", "os.execv('/bin/true', ['true'])"])
def test_ways_around_the_http_library_in_python(attempt):
    assert isolated(f"limit()\nprint(json.dumps(attempt(lambda: {attempt})))") == "stopped"


@linux
def test_what_the_gate_does_not_cover_is_known(site):
    """Native code walks past this gate. The tool list and the approval say so; the kernel limit does not have this gap."""
    code = ("import ctypes, struct\nlimit(addresses=())\nc = ctypes.CDLL(None, use_errno=True)\ns = c.socket(2, 1, 0)\n"
            "a = struct.pack('=HH4s8x', 2, socket.htons(port), socket.inet_aton('127.0.0.1'))\nprint(json.dumps(c.connect(s, a, 16)))")
    assert isolated(code, site) == 0
    assert "Native code is not covered" in g.LIMIT_TEXT[g.Limit.LIBRARY]


@pytest.mark.skipif(sys.platform == "linux", reason="for systems where nothing was tested")
def test_no_control_is_claimed_elsewhere():
    assert not any(g.available(kind)[0] for kind in (g.Limit.KERNEL, g.Limit.LIBRARY, g.Limit.BROWSER))


def test_programs_without_a_control_are_never_called_limited():
    for kind in (g.Limit.ARGUMENTS, g.Limit.PROGRAM):
        assert g.available(kind)[0] is False
