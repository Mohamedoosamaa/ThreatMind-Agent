"""Dashboard token, protection against guessing, and sign-in forms without stored state.

The server cannot tell its owner from an attacker: both come from this machine, and there is one shared token. So wrong
attempts are limited for every token in the same way, however strong it is or looks. While a counter is empty, not even
the right token is accepted there; otherwise guessing could go on. What keeps the owner working are separate counters,
one for each browser that signed in before, and sessions and live streams, which need no sign-in.

``new_token`` makes a token from 256 random bits. Its form only helps to notice typing errors. It proves nothing about
the origin: anybody can compute the check characters for any content. So no decision about trust depends on it.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from threading import RLock
from time import monotonic
from typing import Callable

from .token_strength import GENERATED_FORMAT, LONGEST, REQUIRED_BITS, strength

MINIMUM_LENGTH, MAXIMUM_LENGTH = 32, LONGEST
NEW_TOKEN_COMMAND = "treatmind-web-dashboard --new-token"
_PREFIX = "tmd1_"


# --------------------------------------------------------------------------- the token
def _check_characters(body: str) -> str:
    return hashlib.sha256(b"treatmind dashboard token v1:" + body.encode("ascii")).hexdigest()[:8]


def _encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def new_token() -> str:
    """256 bits from the operating system's generator, in a form that shows typing errors."""
    while True:
        body = _encode(secrets.token_bytes(32))
        if weakness(body) is None:  # practically always. A token that the server would refuse helps nobody
            return f"{_PREFIX}{body}_{_check_characters(body)}"


def generated_format(token: str) -> bool:
    """Whether the token is written like one of ``new_token``. This proves neither its origin nor its strength: never trust a token for it."""
    found = GENERATED_FORMAT.fullmatch(token)
    return found is not None and found[2] == _check_characters(found[1])  # public information, so no constant time is needed


def mistyped(token: str) -> bool:
    """Whether the token is written like one of ``new_token``, but its check characters are wrong. Only good for a hint."""
    return GENERATED_FORMAT.fullmatch(token) is not None and not generated_format(token)


def weakness(token: str) -> str | None:
    """Why a token is too easy to guess, or None. The reason never contains a part of the token."""
    found = strength(token)
    if found >= REQUIRED_BITS:
        return None
    return (f"its largest random part has about {int(found)} bits of entropy, and {REQUIRED_BITS} are needed. Words, names, dates, sequences, repetitions, "
            "separators and the fixed fields of a UUID count nothing, also when they are encoded, for example in base64")


def validate_token(token: object, name: str = "access_token") -> str:
    """The one check for every dashboard token. Raises ``ValueError`` with a message that never contains the token."""
    if not isinstance(token, str) or not MINIMUM_LENGTH <= len(token) <= MAXIMUM_LENGTH or not token.isascii() or not token.isprintable():
        raise ValueError(f"{name} must be configured as {MINIMUM_LENGTH}-{MAXIMUM_LENGTH} ASCII characters without control characters")
    problem = weakness(token)
    if problem:
        raise ValueError(f"{name} is too easy to guess: {problem}. Create a new one with: {NEW_TOKEN_COMMAND}")
    return token


# --------------------------------------------------------------------------- counters for wrong attempts
class Allowance:
    """Wrong attempts that are answered normally: ``burst`` at once, then one more every ``seconds``. Not locked itself."""

    def __init__(self, burst: int, seconds: float, clock: Callable[[], float]):
        self.burst, self.seconds, self._clock = burst, seconds, clock
        self._left, self._seen = float(burst), clock()

    def _refill(self) -> None:
        now = self._clock()
        self._left, self._seen = min(self.burst, self._left + (now - self._seen) / self.seconds), now

    def take(self) -> bool:
        self._refill()
        if self._left < 1:
            return False
        self._left -= 1
        return True

    def give_back(self) -> None:
        self._left = min(self.burst, self._left + 1)

    def wait(self) -> int:
        """Whole seconds until the next attempt is answered, at least one."""
        self._refill()
        return max(1, int((1 - self._left) * self.seconds + 0.999))


class SignInGuard:
    """Decides about every sign-in. The limits are the same for every token. Three kinds of counters that do not influence each other:

    * browsers without a valid cookie share one;
    * each known browser has its own. Its cookie comes from an earlier sign-in and opens nothing;
    * programs that send the token with each request share one.
    """

    BROWSER = (10, 6.0)
    PROGRAMS = (100, 1.0)
    KNOWN_BROWSERS = 64
    KNOWN_SECONDS = 30 * 24 * 60 * 60
    FORM_SECONDS = 5 * 60
    REPORT_SECONDS = 60.0
    ATTACK_SECONDS = 5 * 60.0

    def __init__(self, token: str, *, clock: Callable[[], float] = monotonic):
        self._token = validate_token(token).encode("ascii")  # nobody can build a guard, and so a server, with a weak token
        self._clock, self._lock = clock, RLock()
        self._new = Allowance(*self.BROWSER, clock)
        self._programs = Allowance(*self.PROGRAMS, clock)
        self._known: dict[str, tuple[Allowance, float]] = {}
        self._form_key = secrets.token_bytes(32)
        self._refused = 0
        self._reported = self._last_refusal = float("-inf")

    def _right(self, supplied: str) -> bool:
        return hmac.compare_digest(supplied.encode("utf-8", "surrogatepass"), self._token)

    def _decide(self, supplied: str, *allowances: Allowance) -> tuple[bool, int]:
        with self._lock:
            used = next((item for item in allowances if item.take()), None)
            if used is None:
                # Not even the right token is accepted now, whatever it looks like. Otherwise guessing could go on.
                self._refused += 1
                self._last_refusal = self._clock()
                return False, min(item.wait() for item in allowances)
            if self._right(supplied):
                used.give_back()
                return True, 0
            return False, 0

    def browser(self, supplied: str, cookie: str | None) -> tuple[bool, int]:
        """(accepted, seconds to wait) for the sign-in page. Zero seconds and not accepted means a wrong token."""
        with self._lock:
            entry = self._known.get(cookie or "")
            if entry is not None and entry[1] <= self._clock():
                del self._known[cookie]
                entry = None
            # A thief of the cookie could empty the browser's own counter, so the shared one is the second chance.
            return self._decide(supplied, *((entry[0],) if entry else ()), self._new)

    def program(self, supplied: str) -> tuple[bool, int]:
        return self._decide(supplied, self._programs)

    def remember(self, cookie: str | None = None) -> str:
        """The new cookie of a browser that just signed in. Its counter moves along; the old cookie ends."""
        with self._lock:
            entry = self._known.pop(cookie or "", None)
            while len(self._known) >= self.KNOWN_BROWSERS:
                del self._known[next(iter(self._known))]
            name = secrets.token_urlsafe(32)
            self._known[name] = (entry[0] if entry else Allowance(*self.BROWSER, self._clock), self._clock() + self.KNOWN_SECONDS)
            return name

    # ---- the form
    def form_ticket(self) -> tuple[str, str]:
        """(cookie, form value). Nothing is stored, so opening the page often uses nothing up."""
        nonce = f"{secrets.token_urlsafe(18)}.{int(self._clock()) + self.FORM_SECONDS}"
        return nonce, self._sign(nonce)

    def form_valid(self, nonce: str | None, value: str) -> bool:
        end = (nonce or "").rpartition(".")[2]
        if not end.isascii() or not end.isdigit() or len(end) > 15 or int(end) <= self._clock():
            return False
        return hmac.compare_digest(self._sign(nonce).encode("ascii"), value.encode("utf-8", "surrogatepass"))

    def _sign(self, nonce: str) -> str:
        return hmac.new(self._form_key, nonce.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    # ---- what the owner should know
    def report(self) -> int:
        """Attempts refused since the last report, at most once a minute. Zero means that there is nothing to report."""
        with self._lock:
            if not self._refused or self._clock() - self._reported < self.REPORT_SECONDS:
                return 0
            count, self._refused, self._reported = self._refused, 0, self._clock()
            return count

    @property
    def under_attack(self) -> bool:
        with self._lock:
            return self._clock() - self._last_refusal < self.ATTACK_SECONDS
