"""What a person allowed for one assessment: approvals, consents and acknowledged requests.

Only the entry point that a person or a program's author uses creates these objects. The planner, an AI
provider and text from a target have no way to add to them.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from threading import RLock
from typing import Callable, Iterable

TEXT_VERSION = "2026-12-23.1"
REQUEST_RISK = ("A web server can change data on any request, including GET and HEAD. TreatMind can control which requests it sends. "
                "It cannot know or prove what the server does with them.")
APPROVAL_SECONDS = 15 * 60
MAXIMUM_REQUESTS_PER_ADDRESS = 3


@dataclass
class Approval:
    """One use of one operation. With ``digest`` it is valid only for exactly these settings."""
    operation: str
    digest: str | None = None
    created: float = field(default_factory=time.monotonic)
    used: bool = False

    def valid_for(self, operation: str, digest: str) -> bool:
        return (not self.used and operation == self.operation and self.digest in (None, digest)
                and time.monotonic() - self.created <= APPROVAL_SECONDS)


class Authorization:
    """Everything that was allowed for one assessment, and by whom.

    ``approvals``     operations such as ``nmap.scan_network``; each entry allows one run
    ``consents``      recipients such as ``api.shodan.io``
    ``acknowledged``  exact addresses whose request risk the person accepted
    ``standing``      operations that the owner allowed for every assessment
    ``own_services``  hosts, DNS servers or proxies that the owner marked as their own
    ``ask``           called with an ``OperationPreview`` when something is missing; returns True for yes
    """

    def __init__(self, *, actor: str = "program", approvals: Iterable[str | Approval] = (), consents: Iterable[str] = (),
                 acknowledged: Iterable[str] = (), standing: Iterable[str] = (), standing_consents: Iterable[str] = (),
                 own_services: Iterable[str] = (), ask: Callable | None = None):
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
            raise ValueError("actor must name who allows the operations")
        if ask is not None and not callable(ask):
            raise TypeError("ask must be callable")
        self.actor = actor
        self._approvals = [item if isinstance(item, Approval) else Approval(_operation(item)) for item in approvals]
        self.consents = frozenset(_recipient(item) for item in consents)
        self.acknowledged = frozenset(str(item) for item in acknowledged)
        self.standing = frozenset(_operation(item) for item in standing)
        self.standing_consents = frozenset(_recipient(item) for item in standing_consents)
        self.own_services = frozenset(_recipient(item) for item in own_services)
        self.ask = ask
        self._reserved: dict[str, dict[str, int]] = {}
        self._names: dict[str, tuple[str, ...]] = {}
        self._lock = RLock()
        self._assessment: str | None = None

    def bind(self, assessment_id: str) -> None:
        """An authorization is given for one assessment and cannot be carried to another."""
        with self._lock:
            if self._assessment not in (None, assessment_id):
                raise ValueError("this authorization was already used for another assessment")
            self._assessment = assessment_id

    def for_new_assessment(self) -> "Authorization":
        """Only what was allowed for every assessment: standing entries, own services and the question function."""
        return self.with_answers()

    def with_answers(self, *, approvals: Iterable[str | Approval] = (), consents: Iterable[str] = (),
                     acknowledged: Iterable[str] = ()) -> "Authorization":
        """``for_new_assessment`` together with what a person answered for that one assessment."""
        return Authorization(actor=self.actor, approvals=approvals, consents=consents, acknowledged=acknowledged, standing=self.standing,
                             standing_consents=self.standing_consents, own_services=self.own_services, ask=self.ask)

    @property
    def has_single_answers(self) -> bool:
        """Whether it contains answers that are valid for one assessment only."""
        return bool(self._approvals or self.consents or self.acknowledged)

    # ---- questions that do not change anything
    def is_own(self, recipient: str) -> bool:
        return _recipient(recipient) in self.own_services

    def has_consent(self, recipient: str) -> bool:
        return _recipient(recipient) in self.consents | self.standing_consents

    def approval_source(self, operation: str, digest: str) -> str | None:
        """``approved``, ``standing`` or None."""
        with self._lock:
            if any(item.valid_for(operation, digest) for item in self._approvals):
                return "approved"
        return "standing" if operation in self.standing else None

    def approvals_expired(self) -> bool:
        """Whether it contained approvals and none can be used any more, because too much time has passed."""
        with self._lock:
            return bool(self._approvals) and all(time.monotonic() - item.created > APPROVAL_SECONDS for item in self._approvals)

    def described(self) -> list[str]:
        """What a person allowed for this assessment, for its log."""
        with self._lock:
            approved = [item.operation for item in self._approvals]
        return [*(f"Approved once: {item}" for item in approved), *(f"Consent to send data to: {item}" for item in sorted(self.consents)), *(f"Requests accepted for: {item}" for item in sorted(self.acknowledged))]

    # ---- one-time use
    def use_approval(self, operation: str, digest: str) -> str | None:
        with self._lock:
            for item in self._approvals:
                if item.valid_for(operation, digest):
                    item.used = True
                    return "approved"
        return "standing" if operation in self.standing else None

    def add_answer(self, preview) -> None:
        """Record a yes to exactly the question that ``preview`` contains."""
        with self._lock:
            if preview.approval_reasons:
                self._approvals.append(Approval(preview.operation, preview.digest))
            self.consents |= frozenset(_recipient(item) for item in preview.missing_consents)
            if preview.acknowledge:
                self.acknowledged |= {preview.acknowledge}

    def reserve_requests(self, address: str, operation: str, count: int) -> bool:
        """Whether ``count`` requests fit into the limit for one address. The same operation keeps its share."""
        with self._lock:
            shares = self._reserved.setdefault(address, {})
            if operation in shares:
                return shares[operation] >= count
            if sum(shares.values()) + count > MAXIMUM_REQUESTS_PER_ADDRESS:
                return False
            shares[operation] = count
            return True

    def fixed_name(self, name: str, resolve: Callable[[str], tuple[str, ...]]) -> tuple[str, ...]:
        """One lookup for each name and assessment."""
        with self._lock:
            if name not in self._names:
                self._names[name] = tuple(resolve(name))
            return self._names[name]


# Passed by ``EngineAdapter`` when it was built by hand with its own list of operations. Its policy engine has already
# decided. This is an internal part: the supported entry points never pass it.
CHECKED_BY_INTERNAL_POLICY = object()


def _operation(value: str) -> str:
    tool, dot, operation = str(value).strip().partition(".")
    if not (tool and dot and operation):
        raise ValueError(f"an operation is written as tool.operation, for example nmap.scan_network; got {str(value)[:80]!r}")
    return f"{tool}.{operation}"


def _recipient(value: str) -> str:
    text = str(value).strip().casefold().rstrip(".")
    if not text or len(text) > 300 or any(character.isspace() for character in text.replace("unknown dns server", "")):
        raise ValueError(f"not a recipient: {str(value)[:80]!r}")
    return text


def question_text(preview) -> str:
    """The complete question for a person, as plain text."""
    lines = [f"{preview.operation}"]
    lines += [f"  Needs approval: {reason}" for reason in preview.approval_reasons]
    for item in preview.recipients:
        need = " (needs your consent)" if item.name in preview.missing_consents else ""
        lines.append(f"  Sends to {item.name}{need}: {'; '.join(item.data)}. {item.description}".rstrip())
    lines += [f"  Request: {item.count} x {item.method} {item.address}" for item in preview.requests[:20]]
    if len(preview.requests) > 20:
        lines.append(f"  ... and {len(preview.requests) - 20} more")
    if preview.requests:
        lines.append(f"  Risk: {REQUEST_RISK}")
    if preview.program:
        lines.append(f"  Program: {preview.program['path']}, version {preview.program.get('version') or 'unknown'}")
    lines.append(f"  Limit: {preview.limit_text}")
    return "\n".join(lines)


def ask_in_terminal(preview) -> bool:
    """Ask on the terminal. Only a typed yes counts."""
    import sys
    print("\n" + question_text(preview), file=sys.stderr)
    print("Allow exactly this, once? Type yes or no: ", end="", file=sys.stderr, flush=True)
    return sys.stdin.readline().strip().casefold() in ("yes", "y")
