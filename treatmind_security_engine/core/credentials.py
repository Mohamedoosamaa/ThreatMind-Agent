"""Where each credential may go, and a check that it goes nowhere else.

A credential may appear only in the sign-in field of the service it belongs to. The check looks at a
finished request, so a proper sign-in passes and the same value anywhere else stops the request.
Nothing here returns or stores a credential's value; messages name the environment variable only.
"""
from __future__ import annotations

import base64
import logging
import os
import re
import traceback
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, quote, quote_plus, urlsplit

# Shorter values would match ordinary text. The settings page says so.
MINIMUM_LENGTH = 8
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class CredentialRule:
    """One row of the allowlist. ``recipient`` is a host name, or the variable that holds the service's address."""
    variable: str
    recipient: str | None = None        # fixed host
    recipient_variable: str | None = None  # variable with the configured address
    header: str | None = None
    parameter: str | None = None
    basic: bool = False                 # part of a basic sign-in, base64-encoded

    def recipients(self, environment: Mapping[str, str]) -> frozenset[str]:
        hosts = {self.recipient} if self.recipient else set()
        if self.recipient_variable:
            hosts.add((urlsplit(environment.get(self.recipient_variable, "")).hostname or "").casefold())
        return frozenset(filter(None, hosts))


CREDENTIAL_RULES = (
    # The only credential allowed in an address, because Shodan requires it.
    CredentialRule("SHODAN_API_KEY", "api.shodan.io", parameter="key"),
    CredentialRule("CENSYS_API_ID", "search.censys.io", header="authorization", basic=True),
    CredentialRule("CENSYS_API_SECRET", "search.censys.io", header="authorization", basic=True),
    CredentialRule("TREATMIND_VIRUSTOTAL_API_KEY", "www.virustotal.com", header="x-apikey"),
    CredentialRule("TREATMIND_ABUSEIPDB_API_KEY", "api.abuseipdb.com", header="key"),
    CredentialRule("TREATMIND_MISP_API_KEY", recipient_variable="TREATMIND_MISP_URL", header="authorization"),
    CredentialRule("TREATMIND_ELASTIC_API_KEY", recipient_variable="TREATMIND_ELASTIC_URL", header="authorization"),
    CredentialRule("TREATMIND_SPLUNK_API_KEY", recipient_variable="TREATMIND_SPLUNK_URL", header="authorization"),
    CredentialRule("ANTHROPIC_API_KEY", "api.anthropic.com", "ANTHROPIC_BASE_URL", header="authorization"),
    CredentialRule("ANTHROPIC_API_KEY", "api.anthropic.com", "ANTHROPIC_BASE_URL", header="x-api-key"),
    CredentialRule("ANTHROPIC_AUTH_TOKEN", "api.anthropic.com", "ANTHROPIC_BASE_URL", header="authorization"),
    CredentialRule("SOVEREIGNEG_API_KEY", "backend.sovereigneg.com", header="authorization"),
    # These are not sent over HTTP. LDAP has its own sign-in; the others never leave the process.
    CredentialRule("TREATMIND_LDAP_PASSWORD"), CredentialRule("TREATMIND_DASHBOARD_TOKEN"),
    CredentialRule("TREATMIND_JWT_TOKEN"), CredentialRule("TREATMIND_JWT_KEY"), CredentialRule("TREATMIND_JOSE_TOKEN"),
    CredentialRule("TREATMIND_JOSE_KEY"), CredentialRule("TREATMIND_TEST_PASSWORD"), CredentialRule("TREATMIND_PASSWORD_HASH"),
)
CREDENTIAL_VARIABLES = tuple(dict.fromkeys(rule.variable for rule in CREDENTIAL_RULES))


class CredentialMisplaced(PermissionError):
    """A credential was about to leave its own sign-in field. The message never contains the value."""


_withheld: dict[str, str] = {}


def withhold(names: Iterable[str]) -> None:
    """Remove variables from this process's environment, so that started programs do not inherit them.

    The known credentials among them stay recognizable here. Otherwise this process could no longer notice that the
    key of another service is about to be sent, logged or reported.
    """
    for name in tuple(names):
        value = os.environ.pop(name, None)
        if value and name in CREDENTIAL_VARIABLES:
            _withheld[name] = value


def configured(environment: Mapping[str, str] | None = None, extra: Iterable[str] = ()) -> dict[str, str]:
    """Credentials that are set and long enough to be recognized. ``extra`` names further variables."""
    environment = os.environ if environment is None else environment
    withheld = _withheld if environment is os.environ else {}
    return {name: value for name in (*CREDENTIAL_VARIABLES, *extra)
            if len(value := (environment.get(name) or withheld.get(name) or "").strip()) >= MINIMUM_LENGTH}


def _forms(value: str) -> tuple[str, ...]:
    raw = value.encode("utf-8")
    encoded = {base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode()}
    return tuple({value, quote(value, safe=""), quote_plus(value), *(item.rstrip("=") for item in encoded)})


def find(text: Any, environment: Mapping[str, str] | None = None, extra: Iterable[str] = ()) -> tuple[str, ...]:
    """Names of the configured credentials whose value occurs in ``text``, plain or encoded."""
    text = text.decode("utf-8", "replace") if isinstance(text, (bytes, bytearray)) else str(text)
    return tuple(name for name, value in configured(environment, extra).items() if any(form in text for form in _forms(value)))


def require_absent(value: Any, place: str, environment: Mapping[str, str] | None = None) -> None:
    """Refuse to put a credential into ``place``, for example a prompt or an audit record."""
    found = find(value, environment)
    if found:
        raise CredentialMisplaced(f"The value of {', '.join(found)} must not appear in {place}.")


def scrub(text: str, environment: Mapping[str, str] | None = None) -> str:
    for name, value in configured(environment).items():
        for form in _forms(value):
            text = text.replace(form, f"[value of {name}]")
    return text


def redact_text(text: str, environment: Mapping[str, str] | None = None) -> str:
    """``scrub``, and also everything that looks like a secret although its value is not known: assignments, sign-in headers, tokens and private keys."""
    from ..reporting.generator import _INLINE_ASSIGNMENT, _INLINE_SECRET, _JWT, _PEM, _URL_SECRET_PARAMETER, _URL_USERINFO
    text = _PEM.sub("[REDACTED PRIVATE KEY]", scrub(text, environment))
    text = _INLINE_ASSIGNMENT.sub(r"\1\2[REDACTED]", _INLINE_SECRET.sub(r"\1[REDACTED]", text))
    return _JWT.sub("[REDACTED TOKEN]", _URL_SECRET_PARAMETER.sub(r"\1[REDACTED]", _URL_USERINFO.sub(r"\1[REDACTED]@", text)))


def scrub_value(value: Any, environment: Mapping[str, str] | None = None) -> Any:
    """``scrub`` for nested results. Keys are kept."""
    if isinstance(value, str):
        return scrub(value, environment)
    if isinstance(value, Mapping):
        return {key: scrub_value(item, environment) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(scrub_value(item, environment) for item in value) if type(value) in (list, tuple) else value
    return value


def check_request(method: str, url: str, headers: Iterable[tuple[str, str]], body: Any = b"", *,
                  environment: Mapping[str, str] | None = None, token_variable: str | None = None,
                  token_host: str | None = None) -> None:
    """Allow a credential in its own field to its own recipient, and stop the request if it is anywhere else.

    ``token_variable`` and ``token_host`` describe the approved token of an API test.
    """
    environment = os.environ if environment is None else environment
    extra = (token_variable,) if token_variable else ()
    credentials = configured(environment, extra)
    if not credentials:
        return
    parts = urlsplit(str(url))
    host = (parts.hostname or "").casefold()
    protected = parts.scheme in ("https", "wss") or host in _LOOPBACK
    rules = list(CREDENTIAL_RULES)
    if token_variable:
        rules.append(CredentialRule(token_variable, (token_host or "").casefold(), header="authorization"))
    headers = [(str(name).casefold(), value.decode("latin-1") if isinstance(value, bytes) else str(value)) for name, value in headers]
    if isinstance(body, str):
        body = body.encode("utf-8")
    body = body if isinstance(body, (bytes, bytearray)) else b""
    for variable, value in credentials.items():
        forms = _forms(value)
        # One value under two names may go wherever either of them may go.
        same = {name for name, other in credentials.items() if other == value}
        own = [rule for rule in rules if rule.variable in same and protected and host in rule.recipients(environment)]
        # Each parameter as it stands in the address and decoded. Decoding alone would turn a plain "+" into a space.
        parameters = [(name, f"{text}\n{piece}") for piece in parts.query.split("&") for name, text in parse_qsl(piece, keep_blank_values=True)]
        outside = [f"{parts.scheme}://{parts.netloc}{parts.path}#{parts.fragment}", method, bytes(body).decode("utf-8", "replace")]
        outside += [item for name, text in parameters if not any(rule.parameter == name for rule in own) for item in (name, text)]
        for name, text in headers:
            if any(rule.header == name for rule in own):
                continue
            if name in ("authorization", "proxy-authorization") and text.casefold().startswith("basic "):
                try:  # a pair such as id:secret is encoded together
                    text += " " + base64.b64decode(text[6:] + "==").decode("utf-8", "replace")
                except ValueError:
                    pass
            outside += [name, text]
        if any(form in item for form in forms for item in outside):
            raise CredentialMisplaced(f"The request to {host or 'an unknown host'} was stopped: the value of {variable} is not in its own "
                                      "sign-in field.")


# --------------------------------------------------------------------------- unknown secrets in text from people
_KNOWN_FORMATS = re.compile(
    r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bAKIA[0-9A-Z]{16}\b"
    r"|\bASIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_-]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bglpat-[A-Za-z0-9_-]{18,}"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|-----BEGIN [^-]*PRIVATE KEY-----"
    r"|(?i:\bbearer\s+[A-Za-z0-9._~+/-]{8,})"
    r"|(?i:\b(?:password|passwd|passphrase|secret|token|api[_ -]?key)\b\s*(?:[=:]|\bis\b)\s*\S+)")
_ADDRESS_SIGN_IN = re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@", re.I)
_ADDRESS_PARAMETER = re.compile(r"[?&](?:password|passwd|secret|token|access_token|refresh_token|api_?key|key|auth|jwt|session)=[^&\s]+", re.I)


def looks_secret(text: str) -> bool:
    """Whether text typed by a person contains something in a known secret format. Unknown formats can pass."""
    return bool(_KNOWN_FORMATS.search(text) or _ADDRESS_SIGN_IN.search(text) or _ADDRESS_PARAMETER.search(text))


def require_no_secret(value: str, place: str, environment: Mapping[str, str] | None = None) -> None:
    require_absent(value, place, environment)
    if looks_secret(value):
        raise CredentialMisplaced(f"The {place} seems to contain a password, key or token. Remove it.")


# --------------------------------------------------------------------------- logs of the HTTP and provider libraries
_LIBRARY_LOGGERS = ("urllib3", "requests", "httpx", "httpcore", "httpx2", "aiohttp", "anthropic", "openai", "shodan", "censys", "treatmind")
_previous_factory = None


def protect_logs() -> None:
    """Remove configured credentials from log lines of these libraries before any handler sees them."""
    global _previous_factory
    if _previous_factory is not None:
        return
    _previous_factory = previous = logging.getLogRecordFactory()

    def factory(name, *args, **options):
        record = previous(name, *args, **options)
        if name.partition(".")[0].partition("_")[0] in _LIBRARY_LOGGERS and configured():
            try:
                record.msg, record.args = scrub(record.getMessage()), ()
                if record.exc_info and record.exc_info[0] is not None:
                    record.exc_text = scrub("".join(traceback.format_exception(*record.exc_info)).rstrip())
                    record.exc_info = None
            except Exception:
                record.msg, record.args, record.exc_info = "[log line withheld]", (), None
        return record
    logging.setLogRecordFactory(factory)
