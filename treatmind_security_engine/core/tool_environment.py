"""The environment variables that a tool's own process, and every program it starts, may see.

A started program inherits all variables of its parent. Without this step, a scanner for one service could read the
keys of all others. Three rules:

* a reviewed tool gets a short list of system variables, TreatMind settings and what ``registry/dependency_manifest.py``
  names for this tool;
* the package installer gets a short list of system, network, pip and compiler variables;
* a scanner of the operator keeps its variables, except those that look like a secret and that it does not name.

Whether something is a secret is judged by the name and by the form of the value. A secret with a harmless name in an
unknown form cannot be recognized. The first two lists do not depend on that, because they leave out unknown names.

This stops inheritance. It is no protection from a hostile program that runs under the same user account and reads
the memory or the files of other processes.
"""
from __future__ import annotations

import os
import re
from typing import Iterable, Mapping

from . import credentials

FURTHER_NAMES_ENV = "TREATMIND_TOOL_ENVIRONMENT"

# Upper case, because Windows does not distinguish.
_SYSTEM = frozenset((
    "PATH HOME USER LOGNAME SHELL LANG LANGUAGE TZ TMPDIR TEMP TMP PWD TERM DISPLAY VIRTUAL_ENV LD_LIBRARY_PATH "
    "SSL_CERT_FILE SSL_CERT_DIR REQUESTS_CA_BUNDLE CURL_CA_BUNDLE "
    "SYSTEMROOT SYSTEMDRIVE WINDIR COMSPEC PATHEXT OS APPDATA LOCALAPPDATA PROGRAMDATA ALLUSERSPROFILE PUBLIC USERPROFILE USERNAME "
    "USERDOMAIN COMPUTERNAME HOMEDRIVE HOMEPATH PROGRAMFILES PROGRAMFILES(X86) PROGRAMW6432 COMMONPROGRAMFILES COMMONPROGRAMFILES(X86) "
    "COMMONPROGRAMW6432 NUMBER_OF_PROCESSORS PROCESSOR_ARCHITECTURE PROCESSOR_IDENTIFIER PSMODULEPATH").split())
_PREFIXES = ("LC_", "XDG_", "PYTHON")
# A proxy address can contain a sign-in, so tools without network do not get it.
_PROXIES = frozenset(("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"))
# Addresses of a private package index can contain a sign-in as well. pip needs them, and nothing else gets them.
_PIP = frozenset(("PIP_INDEX_URL PIP_EXTRA_INDEX_URL PIP_NO_INDEX PIP_FIND_LINKS PIP_TRUSTED_HOST PIP_CERT PIP_CLIENT_CERT PIP_PROXY "
                  "PIP_CONFIG_FILE PIP_CACHE_DIR PIP_TIMEOUT PIP_DEFAULT_TIMEOUT PIP_RETRIES").split())
_COMPILER = frozenset(("CC CXX CPP AR LD CFLAGS CXXFLAGS CPPFLAGS LDFLAGS ARCHFLAGS MACOSX_DEPLOYMENT_TARGET SDKROOT PKG_CONFIG PKG_CONFIG_PATH "
                       "INCLUDE LIB LIBPATH VCINSTALLDIR VCTOOLSINSTALLDIR WINDOWSSDKDIR DISTUTILS_USE_SDK MSSDK CARGO_HOME RUSTUP_HOME "
                       "SOURCE_DATE_EPOCH").split())

_SECRET_NAME = re.compile(
    r"KEY(?:$|_|S$|S_|ID)|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|COOKIE|BEARER|PRIVATE|WEBHOOK|SIGNATURE"
    r"|(?:^|_)(?:PASS|PWD|PW|AUTH|AUTHORIZATION|PAT|HASH|SAS|DSN|OTP|PIN)(?:$|_)|(?<!OLD)PWD$|CONN(?:ECTION)?_?STR"
    r"|(?:DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|POSTGRESQL|PG|MYSQL|MARIADB|MSSQL|AMQP|RABBITMQ|BROKER|CELERY|ELASTIC|LDAP|SMTP)_?(?:URL|URI)(?:$|_)")


def looks_secret(name: str, value: str = "") -> bool:
    """Whether a variable probably holds a secret. In doubt, yes: a withheld variable can be named, a leaked key cannot be recalled."""
    upper = name.upper()
    if upper == "PWD" or upper in _PROXIES:
        return False
    return upper in credentials.CREDENTIAL_VARIABLES or bool(_SECRET_NAME.search(upper)) or credentials.looks_secret(value)


def _matches(name: str, wanted: Iterable[str]) -> bool:
    """``wanted`` holds names, or beginnings that end with ``*``."""
    return any(name.startswith(item[:-1]) if item.endswith("*") else name == item for item in wanted)


def _names_of(tool_id: str) -> tuple[str, ...] | None:
    from ..registry.dependency_manifest import TOOLS
    needs = TOOLS.get(tool_id)
    return None if needs is None else (*needs.configuration, *needs.credentials, *needs.optional, *needs.environment)


def _requested(environment: Mapping[str, str]) -> frozenset[str]:
    return frozenset(filter(None, (item.strip().upper() for item in environment.get(FURTHER_NAMES_ENV, "").split(","))))


def refused_names(environment: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """Names in ``TREATMIND_TOOL_ENVIRONMENT`` that are not passed on, because they look like a secret."""
    environment = os.environ if environment is None else environment
    values = {name.upper(): value for name, value in environment.items()}
    return tuple(sorted(name for name in _requested(environment) if looks_secret(name, values.get(name, ""))))


def notice(environment: Mapping[str, str] | None = None) -> str | None:
    """What the operator should know at the start, without any value."""
    refused = refused_names(environment)
    return (f"{FURTHER_NAMES_ENV}: {', '.join(refused)} looks like a secret and is not passed to any tool. The list is for "
            "harmless settings only.") if refused else None


def for_tool(tool_id: str, environment: Mapping[str, str] | None = None, *, network: bool = True,
             own: Iterable[str] = ()) -> dict[str, str]:
    """What a reviewed tool, or a program of that name, may see. ``own`` names variables chosen for this run."""
    environment = os.environ if environment is None else environment
    wanted, further = (*(_names_of(tool_id) or ()), *filter(None, own)), _requested(environment)

    def allowed(name: str, value: str) -> bool:
        upper = name.upper()
        if name in wanted:
            return True
        if upper in _PROXIES:
            return network
        if looks_secret(name, value):
            return False
        return upper in _SYSTEM or upper in further or upper.startswith((*_PREFIXES, "TREATMIND_")) or _matches(name, wanted)
    return {name: value for name, value in environment.items() if allowed(name, value)}


def for_installer(environment: Mapping[str, str] | None = None) -> dict[str, str]:
    """For pip and for new environments. A package that is built from source runs its own code with these variables."""
    environment = os.environ if environment is None else environment

    def allowed(name: str, value: str) -> bool:
        upper = name.upper()
        if upper in _PROXIES or upper in _PIP:
            return True
        return (upper in _SYSTEM or upper in _COMPILER or upper.startswith(_PREFIXES)) and not looks_secret(name, value)
    return {name: value for name, value in environment.items() if allowed(name, value)}


def for_own_scanner(environment: Mapping[str, str] | None = None, *, network: bool = True, named: Iterable[str] = ()) -> dict[str, str]:
    """For a scanner of the operator. TreatMind cannot know its variables, so only what looks like a secret is withheld."""
    environment, named = os.environ if environment is None else environment, set(filter(None, named))
    return {name: value for name, value in environment.items()
            if name in named or (network if name.upper() in _PROXIES else not looks_secret(name, value))}


def for_program_of(scanner, *, network: bool = True) -> dict[str, str]:
    """What ``scanner`` and a program that it starts may see."""
    tool_id = getattr(scanner, "name", "")
    named = (getattr(getattr(scanner, "target", None), "auth_env", None), *getattr(scanner, "needed_environment", ()))
    reviewed = type(scanner).__module__.startswith(__package__.rpartition(".")[0] + ".scanners.") and _names_of(tool_id) is not None
    return for_tool(tool_id, network=network, own=named) if reviewed else for_own_scanner(network=network, named=named)


def enter(scanner, *, network: bool = True) -> None:
    """Reduce the environment of this process for good. Only for the process that runs this one scanner."""
    kept = for_program_of(scanner, network=network)
    credentials.withhold(name for name in os.environ if name not in kept)
