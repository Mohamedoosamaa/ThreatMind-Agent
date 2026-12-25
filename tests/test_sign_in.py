"""Guessing the dashboard token is limited for every token, whatever it looks like."""
import base64
import hashlib
import json
import os
import random
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlencode

import pytest

from test_platform_api import Stream
from test_platform_api import dashboard as platform_dashboard
from treatmind_security_engine.agent import sign_in
from treatmind_security_engine.agent.sign_in import SignInGuard, generated_format, mistyped, new_token, validate_token

OWN = secrets.token_urlsafe(32)      # made as the README said before
GENERATED = new_token()


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


# ---------------------------------------------------------------- the token
def test_generated_tokens_have_256_random_bits_and_are_accepted():
    tokens = [new_token() for _ in range(3000)]
    assert len(set(tokens)) == 3000 and all(map(generated_format, tokens))
    assert all(len(token) == 57 and token.isascii() for token in tokens)
    raw = [base64.urlsafe_b64decode(token[5:48] + "=") for token in tokens]
    assert {len(item) for item in raw} == {32}
    ones = sum(bin(int.from_bytes(item, "big")).count("1") for item in raw) / (3000 * 256)
    assert 0.49 < ones < 0.51  # 768,000 bits: by chance, 17 standard deviations away
    assert all(validate_token(token) == token for token in tokens[:300])


def test_the_generator_is_the_one_of_the_operating_system(monkeypatch):
    asked = []
    real = secrets.token_bytes
    monkeypatch.setattr(sign_in.secrets, "token_bytes", lambda size: asked.append(size) or real(size))
    new_token()
    assert asked == [32]


def test_a_typing_error_or_another_token_is_not_the_generated_format():
    changed = GENERATED[:10] + ("A" if GENERATED[10] != "A" else "B") + GENERATED[11:]
    assert not any(map(generated_format, (changed, GENERATED[:-1], GENERATED + "0", GENERATED.upper(), OWN, "tmd1_", "", "é" * 57)))


def forged(raw):
    """What anybody can do: write any 32 bytes like a generated token, with the right check characters. All of this is public."""
    body = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    return f"tmd1_{body}_{hashlib.sha256(b'treatmind dashboard token v1:' + body.encode()).hexdigest()[:8]}"


COUNTING = forged(bytes(range(32)))              # the token from the review: nothing in it is secret
HANDMADE = forged(hashlib.sha256(b"treatmind test").digest())  # looks random, but the program did not make it


def test_the_token_of_the_review_has_the_right_form_and_is_refused_everywhere():
    assert COUNTING == "tmd1_AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8_033e2f5d" and generated_format(COUNTING)
    for use in (validate_token, SignInGuard):
        with pytest.raises(ValueError, match="too easy to guess"):
            use(COUNTING)


@pytest.mark.parametrize("raw", [
    bytes(32), b"\x01\x92\xa3\xf4" * 8, bytes(range(31, -1, -1)), bytes(item * 7 % 256 for item in range(32)), bytes(item * item % 256 for item in range(32)),
    b"".join(item.to_bytes(4, "little") for item in range(1000, 1008)), (20261224).to_bytes(32, "big"), b"ThreatMind dashboard token 2026!", "لوحة تحكم آمنة ٢٠٢٦".encode()[:32],
    b"ThreatMind-token".decode().encode("utf-16-le")])
def test_right_check_characters_do_not_make_predictable_content_strong(raw):
    assert generated_format(forged(raw))
    with pytest.raises(ValueError, match="too easy to guess"):
        validate_token(forged(raw))


def test_nothing_in_the_program_remembers_or_decides_by_the_form_of_a_token():
    """The form is public, so it must not change the state of the guard."""
    states = [{name: value for name, value in vars(SignInGuard(token, clock=Clock())).items() if isinstance(value, (bool, int, float, str))} for token in (OWN, GENERATED, HANDMADE)]
    assert states[0] == states[1] == states[2]


def test_wrong_check_characters_only_give_a_hint():
    wrong_end = GENERATED[:-1] + ("0" if GENERATED[-1] != "0" else "1")
    assert mistyped(wrong_end) and not any(map(mistyped, (GENERATED, COUNTING, HANDMADE, OWN, "")))
    assert validate_token(wrong_end) == wrong_end


# ---------------------------------------------------------------- the counters
def wrong(decide, times):
    return [decide("wrong") for _ in range(times)]


KINDS = pytest.mark.parametrize("token", [OWN, GENERATED, HANDMADE], ids=["own token", "generated token", "handmade token"])


@KINDS
def test_every_token_is_limited_and_the_limit_ends(token):
    clock = Clock()
    guard = SignInGuard(token, clock=clock)
    assert [guard.browser(token, None) for _ in range(50)] == [(True, 0)] * 50  # right sign-ins use nothing up
    assert wrong(lambda guess: guard.browser(guess, None), 11) == [(False, 0)] * 10 + [(False, 6)]
    assert guard.browser(token, None) == (False, 6)  # otherwise guessing could go on
    clock.now += 6
    assert guard.browser(token, None) == (True, 0)
    assert wrong(guard.program, 101) == [(False, 0)] * 100 + [(False, 1)]
    assert guard.program(token) == (False, 1)
    clock.now += 1
    assert guard.program(token) == (True, 0)


def test_a_forged_token_gets_no_free_attempts_even_if_the_strength_check_failed(monkeypatch):
    """Second line of defence: without the assessment, somebody who guesses the forged token still meets the limits."""
    monkeypatch.setattr(sign_in, "validate_token", lambda token: token)
    guard = SignInGuard(COUNTING, clock=Clock())
    guesses = [forged(bytes((start + item) % 256 for item in range(32))) for start in range(1, 256)] + [COUNTING]  # an attacker who knows the form
    assert not any(accepted for accepted, _ in (guard.browser(guess, None) for guess in guesses))
    assert not any(accepted for accepted, _ in (guard.program(guess) for guess in guesses))


@KINDS
def test_all_answers_during_an_attack_are_the_same_for_right_and_wrong_tokens(token):
    """While a counter is empty, the answer must not tell whether a guess was right."""
    guard = SignInGuard(token, clock=Clock())
    wrong(lambda guess: guard.browser(guess, None), 10)
    wrong(guard.program, 100)
    assert guard.browser(token, None) == guard.browser("wrong", None) and guard.program(token) == guard.program("wrong")


@KINDS
@pytest.mark.parametrize("way, burst", [("browser", 10), ("program", 100)])
def test_right_sign_ins_in_between_give_no_further_wrong_attempts(token, way, burst):
    """A right token gives back its own attempt and no other, before, between and after the wrong ones."""
    guard = SignInGuard(token, clock=Clock())
    decide = guard.program if way == "program" else lambda guess: guard.browser(guess, None)
    answered = 0
    for number in range(burst * 3):
        decide(token)
        answered += decide(f"wrong {number}") == (False, 0)
    assert answered == burst and decide(token)[0] is False


@pytest.mark.parametrize("guess", ["", " ", "wrong", "é" * 40, "\ud800", "x" * 100_000, GENERATED + " ", GENERATED[:-1], GENERATED.upper(), forged(bytes(range(32))), forged(bytes(32)),
                                   "treatmind_qcmvk2lx2ja3nl2pib6vfxan44"], ids=lambda value: ascii(value)[:24])
def test_every_kind_of_wrong_token_uses_an_attempt(guess):
    """Neither the form nor the length nor broken characters are free."""
    guard = SignInGuard(GENERATED, clock=Clock())
    assert [guard.browser(guess, None) for _ in range(12)] == [(False, 0)] * 10 + [(False, 6)] * 2
    assert [guard.program(guess) for _ in range(102)] == [(False, 0)] * 100 + [(False, 1)] * 2


@KINDS
def test_the_limits_agree_with_a_simple_model_in_any_order(token):
    """5,000 random events, compared with exact counting. The seed is fixed, so a failure can be repeated."""
    chooser, clock = random.Random(token == OWN), Clock()
    guard = SignInGuard(token, clock=clock)
    cookies, rules = [guard.remember(), guard.remember()], {"new": (10, 6.0), "programs": (100, 1.0), 0: (10, 6.0), 1: (10, 6.0)}
    left = {name: float(burst) for name, (burst, _) in rules.items()}
    for _ in range(5000):
        passed = chooser.choice((0, 0, 0, 0, 0, 0, 0, 1.5))  # divided by 6, this is exact
        clock.now += passed
        left = {name: min(rules[name][0], value + passed / rules[name][1]) for name, value in left.items()}
        who, right = chooser.choice(("new", "programs", "programs", "programs", 0, 1)), chooser.random() < 0.2
        supplied = token if right else "wrong"
        accepted, wait = guard.program(supplied) if who == "programs" else guard.browser(supplied, None if who == "new" else cookies[who])
        counter = next((name for name in ((who, "new") if who in (0, 1) else (who,)) if left[name] >= 1), None)
        assert accepted is (right and counter is not None) and (wait > 0) is (counter is None)
        if counter is not None and not right:
            left[counter] -= 1


def test_signing_in_never_assesses_a_supplied_token(monkeypatch):
    """The assessment takes time. It runs at the start for the configured token only, so nobody can keep the server busy with it."""
    guard = SignInGuard(GENERATED, clock=Clock())
    monkeypatch.setattr(sign_in, "strength", lambda token: pytest.fail("assessed"))
    monkeypatch.setattr(sign_in, "validate_token", lambda *args: pytest.fail("validated"))
    assert guard.browser(GENERATED, None) == guard.program(GENERATED) == (True, 0) and guard.program("x" * 256) == guard.browser("x" * 256, None) == (False, 0)


def test_the_only_generator_is_the_one_of_the_operating_system():
    """No part of the program that makes tokens, sessions or cookies uses a generator with a predictable start."""
    folder = Path(sign_in.__file__).parent
    for name in ("sign_in.py", "web_dashboard.py", "platform_service.py", "token_strength.py"):
        code = (folder / name).read_text(encoding="utf-8")
        assert not re.search(r"^\s*(?:import random|from random)|\brandom\.(?:seed|choice|rand|Random|sample|shuffle|getrandbits)|uuid1\(|getnode", code, re.M), name
    assert "secrets.token_bytes(32)" in (folder / "sign_in.py").read_text(encoding="utf-8")


def test_the_three_kinds_of_counters_do_not_influence_each_other():
    guard = SignInGuard(OWN, clock=Clock())
    one, two = guard.remember(), guard.remember()
    wrong(lambda token: guard.browser(token, None), 50)
    wrong(lambda token: guard.browser(token, secrets.token_urlsafe(32)), 50)  # invented cookies count as new browsers
    assert guard.browser(OWN, None)[0] is False and guard.browser(OWN, one) == guard.browser(OWN, two) == guard.program(OWN) == (True, 0)
    wrong(guard.program, 200)
    assert guard.program(OWN)[0] is False and guard.browser(OWN, one) == (True, 0)
    wrong(lambda token: guard.browser(token, one), 50)
    assert guard.browser(OWN, one)[0] is False and guard.browser(OWN, two) == (True, 0)


def test_a_thief_of_the_browser_cookie_must_also_empty_the_shared_counter():
    guard = SignInGuard(OWN, clock=Clock())
    cookie = guard.remember()
    wrong(lambda token: guard.browser(token, cookie), 10)
    assert guard.browser(OWN, cookie) == (True, 0)


def test_a_browser_cookie_ends_after_30_days_and_when_it_is_replaced():
    clock = Clock()
    guard = SignInGuard(OWN, clock=clock)
    cookie = guard.remember()
    clock.now += guard.KNOWN_SECONDS - 1
    wrong(lambda token: guard.browser(token, None), 11)
    assert guard.browser(OWN, cookie) == (True, 0)
    clock.now += 1
    wrong(lambda token: guard.browser(token, None), 11)
    assert guard.browser(OWN, cookie)[0] is False
    old = guard.remember()
    new = guard.remember(old)
    assert guard.browser(OWN, old)[0] is False and guard.browser(OWN, new) == (True, 0)


def test_the_number_of_known_browsers_is_limited():
    guard = SignInGuard(OWN, clock=Clock())
    cookies = [guard.remember() for _ in range(guard.KNOWN_BROWSERS + 5)]
    assert len(guard._known) == guard.KNOWN_BROWSERS and cookies[-1] in guard._known and cookies[0] not in guard._known


def test_attempts_at_the_same_moment_do_not_slip_through():
    guard, answers = SignInGuard(OWN, clock=Clock()), []
    start = threading.Barrier(40)

    def attack():
        start.wait()
        answers.extend(wrong(lambda token: guard.browser(token, None), 50))
    threads = [threading.Thread(target=attack) for _ in range(40)]
    [thread.start() for thread in threads]
    [thread.join() for thread in threads]
    assert len(answers) == 2000 and answers.count((False, 0)) == 10


def test_a_form_works_five_minutes_and_only_at_its_own_server():
    clock = Clock()
    guard, other = SignInGuard(OWN, clock=clock), SignInGuard(OWN, clock=clock)
    nonce, value = guard.form_ticket()
    assert guard.form_valid(nonce, value) and not other.form_valid(nonce, value)
    later = nonce.rpartition(".")[0] + ".9999999"
    for pair in ((nonce, "0" * 64), (nonce, "é"), (later, value), (None, value), ("", ""), ("x.²", value), ("é.99999", value), ("x." + "9" * 5000, value)):
        assert not guard.form_valid(*pair)
    clock.now += guard.FORM_SECONDS
    assert not guard.form_valid(nonce, value)


def test_attacks_are_reported_once_a_minute_with_their_number():
    clock = Clock()
    guard = SignInGuard(OWN, clock=clock)
    assert guard.report() == 0 and not guard.under_attack
    wrong(guard.program, 105)
    assert guard.under_attack and guard.report() == 5 and guard.report() == 0
    wrong(guard.program, 3)
    assert guard.report() == 0
    clock.now += 60
    assert guard.report() == 3
    clock.now += guard.ATTACK_SECONDS
    assert not guard.under_attack


# ---------------------------------------------------------------- the real server
class Board:
    """A dashboard with a chosen token, and raw requests to it."""

    def __init__(self, value, token):
        self.value, self.port, self.token = value, value.port, token
        value.server.guard = SignInGuard(token)  # the fixture of the other tests starts with a fixed token

    def request(self, method, path, headers=None, body=None):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(method, path, body, headers or {})
            response = connection.getresponse()
            text = response.read().decode("utf-8", "replace")
            cookies = dict(value.split(";")[0].split("=", 1) for name, value in response.getheaders() if name.lower() == "set-cookie")
            return response.status, cookies, text, response
        finally:
            connection.close()

    def sign_in(self, token, browser=None):
        status, cookies, page, _ = self.request("GET", "/login")
        assert status == 200
        form = re.search(r'name=csrf_token value="([^"]+)"', page)[1]
        cookie = f"treatmind_login={cookies['treatmind_login']}" + (f"; treatmind_browser={browser}" if browser else "")
        status, cookies, page, response = self.request("POST", "/login", {"Cookie": cookie, "Origin": f"http://127.0.0.1:{self.port}",
                                                                          "Content-Type": "application/x-www-form-urlencoded"}, urlencode({"csrf_token": form, "token": token}))
        if status == 303:
            cookies["page key"] = response.getheader("Location").partition("#page-key=")[2]
        return status, cookies, page, response

    def program(self, token, path="/api/v1/session"):
        return self.request("GET", path, {"Authorization": "Bearer " + token})

    def session(self, cookies, path="/api/v1/session"):
        """With the cookie and the second secret, as the console sends them."""
        return self.request("GET", path, {"Cookie": "treatmind_session=" + cookies["treatmind_session"], "X-TreatMind-Page": cookies["page key"]})[0]


@pytest.fixture(params=[OWN, GENERATED, HANDMADE], ids=["own token", "generated token", "handmade token"])
def board(request, tmp_path):
    with platform_dashboard(tmp_path) as value:
        yield Board(value, request.param)


@pytest.fixture
def generated_board(tmp_path):
    with platform_dashboard(tmp_path) as value:
        yield Board(value, GENERATED)


def test_the_cookies_of_a_sign_in(board):
    status, cookies, _, response = board.sign_in(board.token)
    assert status == 303 and set(cookies) == {"treatmind_session", "treatmind_browser", "treatmind_login", "page key"}
    raw = next(value for name, value in response.getheaders() if name.lower() == "set-cookie" and value.startswith("treatmind_browser="))
    assert {"HttpOnly", "SameSite=Strict", "Path=/login", "Max-Age=2592000"} <= set(raw.split("; ")) and "Secure" not in raw
    browser = cookies["treatmind_browser"]
    for name in ("treatmind_browser", "treatmind_session"):  # it opens nothing, under either name
        assert board.request("GET", "/api/v1/overview", {"Cookie": f"{name}={browser}"})[0] == 401
    assert board.sign_in("wrong" * 8, browser)[0] == 401
    assert board.session(cookies) == 200


def live_stream(board):
    return Stream(board, headers={"Authorization": "Bearer " + board.token})


def test_a_large_attack_from_many_connections(board, capfd):
    """Sign-in page, invented browser cookies and the programs' interface at once, while the owner works."""
    _, first, _, _ = board.sign_in(board.token)
    stop, answers = threading.Event(), []

    def attack(number):
        while not stop.is_set():
            guess = "guess-" + secrets.token_hex(16)
            try:
                answers.append((board.program(guess) if number % 3 == 0 else
                                board.sign_in(guess, secrets.token_urlsafe(32) if number % 3 == 1 else None))[0])
            except OSError:
                answers.append("refused connection")
    with live_stream(board) as stream:
        stream.until(lambda item: item[0] == "ready")
        threads = [threading.Thread(target=attack, args=(number,)) for number in range(12)]
        [thread.start() for thread in threads]
        try:
            deadline = time.monotonic() + 20
            while answers.count(429) < 200 and time.monotonic() < deadline:
                time.sleep(0.05)
            slowest = 0.0
            results = {"new": [], "program": [], "session": []}
            for _ in range(8):
                began = time.monotonic()
                results["new"].append(board.sign_in(board.token)[0])
                results["program"].append(board.program(board.token)[0])
                results["session"].append(board.session(first))
                slowest = max(slowest, time.monotonic() - began)
            known = board.sign_in(board.token, first["treatmind_browser"])[0]
        finally:
            stop.set()
            [thread.join(20) for thread in threads]
        assert answers.count(429) >= 200 and set(answers) <= {401, 429, "refused connection"}
        assert results["session"] == [200] * 8 and known == 303 and slowest < 5
        # The right token may have to wait too; now and then it gets the attempt that is answered again every second or six.
        assert set(results["new"]) <= {303, 429} and set(results["program"]) <= {200, 429} and 429 in results["new"] + results["program"]
        board.value.platform.publish("test.finished", "test")
        messages = stream.until(lambda item: item[1].get("event_type") == "test.finished")  # the live stream went on
    limited = [item[1] for item in messages if item[1].get("event_type") == "auth.login_limited"]
    assert len(limited) == 1 and limited[0]["payload"]["refused_attempts"] >= 1
    text = json.dumps(messages) + "".join(path.read_bytes().decode("latin-1") for path in board.value.platform.database.parent.glob("platform.db*") if not path.name.endswith(("-shm", ".lock")))  # Windows locks these two; they hold no records
    text += "".join(capfd.readouterr())
    assert "guess-" not in text and board.token not in text and not any(first[name] in text for name in ("treatmind_browser", "treatmind_session", "page key"))


def test_the_refusal_is_a_page_with_the_time_and_the_way_out(board):
    answers = [board.sign_in("wrong" * 8) for _ in range(11)]
    status, _, page, response = answers[-1]
    assert [item[0] for item in answers] == [401] * 10 + [429]
    assert 1 <= int(response.getheader("Retry-After")) <= 6 and "Too many wrong sign-ins" in page and "a limit of their own" in page and "csrf_token" in page
    assert board.sign_in(board.token)[0] == 429 and board.program(board.token)[0] == 200  # the right one waits too; programs have their own counter
    health = next(item for item in board.value.platform._checks() if item["component"] == "api")
    assert health["status"] == "DEGRADED" and "wrong dashboard tokens" in health["message"]


def test_a_uuid_or_a_forged_token_is_only_a_wrong_token_for_browsers_and_programs(board):
    """Over HTTP: no special answer, and each one uses an attempt."""
    guesses = ["treatmind_qcmvk2lx2ja3nl2pib6vfxan44", COUNTING, forged(b"x" * 32)]
    assert [board.sign_in(guesses[number % 3])[0] for number in range(11)] == [401] * 10 + [429]
    assert [board.program(guesses[number % 3])[0] for number in range(100)] == [401] * 100
    assert board.program(COUNTING)[0] == 429 and board.program(board.token)[0] in (200, 429)


def test_changed_headers_do_not_help_an_attacker(tmp_path):
    with platform_dashboard(tmp_path) as value:
        board = Board(value, OWN)
        for number in range(110):
            status = board.request("GET", "/api/v1/overview", {"Authorization": "Bearer wrong", "X-Forwarded-For": f"192.0.2.{number}",
                                                               "User-Agent": str(number), "Cookie": f"treatmind_browser={number}"})[0]
        assert status == 429


def test_opening_the_sign_in_page_often_locks_nobody_out(generated_board):
    assert {generated_board.request("GET", "/login")[0] for _ in range(1100)} == {200}
    assert generated_board.sign_in(GENERATED)[0] == 303


def test_a_changed_token_ends_sessions_browsers_and_forms(tmp_path):
    with platform_dashboard(tmp_path) as value:
        board = Board(value, OWN)
        cookies = board.sign_in(OWN)[1]
        value.server.guard, value.server.sessions = SignInGuard(new := new_token()), {}  # what a restart with another token does
        assert board.session(cookies) == 401 and board.program(OWN)[0] == 401 and board.sign_in(OWN)[0] == 401
        assert cookies["treatmind_browser"] not in value.server.guard._known
        assert board.sign_in(new, cookies["treatmind_browser"])[0] == 303


# ---------------------------------------------------------------- connections
def open_connection(board, data=b""):
    connection = socket.create_connection(("127.0.0.1", board.port), timeout=5)
    connection.sendall(data)
    return connection


def ended(connection):
    try:
        return connection.recv(1) == b""
    except ConnectionError:
        return True


HALF = b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 900\r\n\r\na"


@pytest.mark.parametrize("start", [b"", b"GET /login HTTP/1.1\r\nHost:"], ids=["silent", "half a header"])
def test_unfinished_requests_cannot_fill_the_server(generated_board, start):
    server = generated_board.value.server
    waiting = [open_connection(generated_board, start) for _ in range(300)]
    try:
        assert generated_board.sign_in(GENERATED)[0] == 303
        assert len(server.unfinished) <= server.maximum_unfinished_requests
        assert sum("process_request_thread" in thread.name for thread in threading.enumerate()) <= server.maximum_unfinished_requests + 10
        assert ended(waiting[0])  # the oldest one had to go
    finally:
        [connection.close() for connection in waiting]


def test_slow_request_bodies_count_as_unfinished_too(generated_board, monkeypatch):
    port = str(generated_board.port).encode()
    half = HALF.replace(b"Host: x", b"Host: 127.0.0.1:" + port + b"\r\nOrigin: http://127.0.0.1:" + port)
    waiting = [open_connection(generated_board, half) for _ in range(300)]
    try:
        assert generated_board.sign_in(GENERATED)[0] == 303
        assert len(generated_board.value.server.unfinished) <= 64
        assert sum("process_request_thread" in thread.name for thread in threading.enumerate()) <= 74
    finally:
        [connection.close() for connection in waiting]


def test_a_dripping_request_ends_at_the_limit_for_the_whole_request(generated_board):
    server = generated_board.value.server
    server.request_seconds = 1.0
    connection, began = open_connection(generated_board, b"GET /login HTTP/1.1\r\n"), time.monotonic()
    connection.settimeout(0.2)
    while time.monotonic() - began < 8:
        try:
            connection.sendall(b"X")
            if connection.recv(1) == b"":
                break
        except TimeoutError:
            continue
        except ConnectionError:
            break
    assert 0.8 < time.monotonic() - began < 4
    connection.close()


def test_a_live_stream_lives_longer_than_the_limit_for_a_request(generated_board):
    generated_board.value.server.request_seconds = 0.5
    with live_stream(generated_board) as stream:
        stream.until(lambda item: item[0] == "ready")
        time.sleep(1.8)
        generated_board.value.platform.publish("test.finished", "test")
        assert stream.until(lambda item: item[1].get("event_type") == "test.finished")


# ---------------------------------------------------------------- the start command
def start(folder, *arguments, token=None):
    environment = {name: value for name, value in os.environ.items() if name != "TREATMIND_DASHBOARD_TOKEN"}
    environment.update({"PYTHONPATH": str(Path(__file__).resolve().parents[1]), **({"TREATMIND_DASHBOARD_TOKEN": token} if token else {})})
    return subprocess.run([sys.executable, "-m", "treatmind_security_engine.agent.web_dashboard", *arguments], cwd=folder, env=environment,
                          capture_output=True, text=True, timeout=30)


def test_the_command_makes_a_token_and_nothing_else(tmp_path):
    done = start(tmp_path, "--new-token")
    assert done.returncode == 0 and generated_format(done.stdout.strip()) and done.stderr == "" and not list(tmp_path.iterdir())


@pytest.mark.skipif(os.name == "nt", reason="uses POSIX signals")
@pytest.mark.parametrize("token, noted", [(OWN, False), (GENERATED, False), (HANDMADE, False), (GENERATED[:-1] + ("0" if GENERATED[-1] != "0" else "1"), True)])
def test_only_a_typing_error_starts_with_a_note_after_the_address(tmp_path, token, noted):
    process = subprocess.Popen([sys.executable, "-m", "treatmind_security_engine.agent.web_dashboard", "--database", "new.db", "--confirm-local-filesystem", "--port", "0"],
                               cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                               env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1]), "PYTHONUNBUFFERED": "1", "TREATMIND_DASHBOARD_TOKEN": token})
    try:
        assert "listening at" in process.stdout.readline()
        if noted:
            assert "with a typing error" in process.stdout.readline()
        process.terminate()
        rest, _ = process.communicate(timeout=20)
        assert process.returncode == 0 and "Note" not in rest and token not in rest
    finally:
        process.kill()
