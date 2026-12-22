"""Typed, non-executing contracts for optional agent planning providers."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol

from .models import TargetReference
from .schemas import freeze_json_object, validate_identifier


@dataclass(frozen=True)
class PlanCandidate:
    """One operation already admitted by the deterministic policy planner."""

    step_id: str
    tool_id: str
    operation_id: str

    def __post_init__(self):
        validate_identifier(self.step_id, "step_id")
        validate_identifier(self.tool_id, "tool_id")
        validate_identifier(self.operation_id, "operation_id")

    def to_dict(self) -> dict[str, str]:
        return {"step_id": self.step_id, "tool_id": self.tool_id,
                "operation_id": self.operation_id}


@dataclass(frozen=True)
class PlanningRequest:
    """Secret-free, bounded input supplied to a provider for proposing a subset."""

    assessment_id: str
    objective: str
    target_ref: TargetReference
    authorized_scope_ref: tuple[str, ...]
    candidates: tuple[PlanCandidate, ...]

    def __post_init__(self):
        validate_identifier(self.assessment_id, "assessment_id")
        if not isinstance(self.target_ref, TargetReference):
            raise TypeError("target_ref must be a TargetReference")
        if not isinstance(self.objective, str) or not self.objective.strip() or len(self.objective) > 2000:
            raise ValueError("objective must contain 1-2000 non-whitespace characters")
        freeze_json_object({"objective": self.objective}, "planning request", 16 * 1024)
        if not isinstance(self.authorized_scope_ref, (tuple, list)) or not self.authorized_scope_ref:
            raise ValueError("authorized_scope_ref must be a nonempty sequence")
        scope = tuple(self.authorized_scope_ref)
        if any(not isinstance(item, str) or not item.strip() or len(item) > 512 for item in scope):
            raise ValueError("authorized_scope_ref entries must be nonempty strings up to 512 characters")
        if len(set(scope)) != len(scope):
            raise ValueError("authorized_scope_ref entries must be unique")
        if not isinstance(self.candidates, (tuple, list)) or len(self.candidates) > 64:
            raise ValueError("candidates must contain at most 64 plan candidates")
        candidates = tuple(self.candidates)
        if any(not isinstance(item, PlanCandidate) for item in candidates):
            raise TypeError("candidates must contain only PlanCandidate values")
        step_ids = tuple(item.step_id for item in candidates)
        if len(set(step_ids)) != len(step_ids):
            raise ValueError("candidate step IDs must be unique")
        object.__setattr__(self, "authorized_scope_ref", scope)
        object.__setattr__(self, "candidates", candidates)

    def to_dict(self) -> dict[str, Any]:
        return {"assessment_id": self.assessment_id, "objective": self.objective,
                "target_ref": self.target_ref.to_dict(),
                "authorized_scope_ref": list(self.authorized_scope_ref),
                "candidates": [candidate.to_dict() for candidate in self.candidates]}


@dataclass(frozen=True)
class PlanProposal:
    """A provider may select candidate IDs and provide short, untrusted rationales.

    It cannot add tool IDs, operation IDs, parameters, target data, scope, or
    execution settings. All executable steps come from the policy-filtered
    deterministic candidate plan.
    """

    selected_step_ids: tuple[str, ...]
    rationales: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if not isinstance(self.selected_step_ids, (tuple, list)) or len(self.selected_step_ids) > 64:
            raise ValueError("selected_step_ids must contain at most 64 step IDs")
        selected = tuple(validate_identifier(value, "selected_step_id") for value in self.selected_step_ids)
        if len(set(selected)) != len(selected):
            raise ValueError("selected_step_ids must not contain duplicates")
        if not isinstance(self.rationales, (tuple, list)) or len(self.rationales) > 64:
            raise ValueError("rationales must contain at most 64 entries")
        rationales = []
        for pair in self.rationales:
            if not isinstance(pair, (tuple, list)) or len(pair) != 2:
                raise ValueError("rationales entries must be (step_id, rationale) pairs")
            step_id = validate_identifier(pair[0], "rationale step_id")
            rationale = pair[1]
            if not isinstance(rationale, str) or len(rationale) > 512:
                raise ValueError("rationales must be strings of at most 512 characters")
            freeze_json_object({"rationale": rationale}, "provider rationale", 4096)
            rationales.append((step_id, rationale))
        if len({step_id for step_id, _ in rationales}) != len(rationales):
            raise ValueError("rationale step IDs must be unique")
        if any(step_id not in selected for step_id, _ in rationales):
            raise ValueError("rationale step IDs must refer to selected steps")
        object.__setattr__(self, "selected_step_ids", selected)
        object.__setattr__(self, "rationales", tuple(rationales))

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PlanProposal":
        if not isinstance(data, Mapping) or set(data) != {"selected_step_ids", "rationales"}:
            raise ValueError("provider proposal fields do not match the schema")
        rationales = data["rationales"]
        if not isinstance(rationales, (tuple, list)):
            raise TypeError("rationales must be a sequence")
        parsed = []
        for item in rationales:
            if not isinstance(item, Mapping) or set(item) != {"step_id", "rationale"}:
                raise ValueError("rationale entries must contain exactly step_id and rationale")
            parsed.append((item["step_id"], item["rationale"]))
        return cls(data["selected_step_ids"], tuple(parsed))

    def to_dict(self) -> dict[str, Any]:
        return {"selected_step_ids": list(self.selected_step_ids),
                "rationales": [{"step_id": step_id, "rationale": rationale}
                               for step_id, rationale in self.rationales]}


class PlannerProvider(Protocol):
    """Provider contract; implementations propose plans but never execute them."""

    def propose(self, request: PlanningRequest) -> PlanProposal | Mapping[str, Any]: ...


PROVIDER_FAILURE_REASON_CODES = frozenset({
    "provider_unavailable", "provider_error", "provider_timeout", "invalid_provider_proposal",
    "provider_auth_failed", "provider_connection_failed", "provider_rate_limited",
    "provider_refused", "provider_busy",
})


class ProviderError(RuntimeError):
    """Classified provider failure carrying only a safe reason code.

    Adapters raise these instead of SDK or transport exceptions so that no
    request, response, header or credential detail crosses into planning,
    events or dashboards. The message is fixed per reason code.
    """

    reason_code = "provider_error"

    def __init__(self, reason_code: str | None = None):
        code = reason_code or type(self).reason_code
        if code not in PROVIDER_FAILURE_REASON_CODES:
            raise ValueError("unsupported provider failure reason code")
        self.reason_code = code
        super().__init__(f"planner provider failed: {code}")


class ProviderAuthenticationError(ProviderError):
    reason_code = "provider_auth_failed"


class ProviderConnectionError(ProviderError):
    reason_code = "provider_connection_failed"


class ProviderTimeoutError(ProviderError):
    reason_code = "provider_timeout"


class ProviderRateLimitedError(ProviderError):
    reason_code = "provider_rate_limited"


class ProviderRefusedError(ProviderError):
    reason_code = "provider_refused"


class ProviderResponseError(ProviderError):
    """The provider answered, but not with a schema-valid proposal."""

    reason_code = "invalid_provider_proposal"


class PlannerUnavailableError(RuntimeError):
    """Provider could not produce a valid proposal; exposes only a safe reason code."""

    def __init__(self, reason_code: str):
        if reason_code not in PROVIDER_FAILURE_REASON_CODES:
            raise ValueError("unsupported planner-unavailable reason code")
        self.reason_code = reason_code
        super().__init__("AI planner is unavailable or returned an invalid proposal")
