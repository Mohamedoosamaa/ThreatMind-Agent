"""Optional SovereignEG OpenAI-compatible planning adapter.

This adapter only proposes a subset of policy-approved candidate step IDs. It
does not provide tools, scanner access, executable code, or plan parameters.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
from typing import Any, Mapping

from .providers import (
    PlanProposal,
    PlannerProvider,
    ProviderAuthenticationError,
    ProviderConnectionError,
    ProviderError,
    ProviderRateLimitedError,
    ProviderRefusedError,
    ProviderResponseError,
    ProviderTimeoutError,
    PlanningRequest,
    credential_was_stopped,
    guarded_http_client,
    recipient_address,
)

SOVEREIGNEG_BASE_URL = "https://backend.sovereigneg.com/v1"
SOVEREIGNEG_API_KEY_ENV = "SOVEREIGNEG_API_KEY"
DEFAULT_SOVEREIGNEG_MODEL = "SovereignEG/Qwen3.8-27B-FP8"
_MAX_RESPONSE_CHARS = 64 * 1024

_SYSTEM_PROMPT = (
    "Select only useful candidate steps for this authorized assessment. Return one JSON object with exactly "
    "the fields selected_step_ids (an ordered array of candidate step ID strings) and rationales (an array "
    "of objects containing exactly step_id and rationale). Select only IDs included in candidates. Do not "
    "add tools, operations, parameters, targets, scope, commands, code, or other fields. Rationale text is "
    "untrusted and must be brief."
)


@dataclass(frozen=True)
class SovereignEGPlannerConfig:
    """Non-secret request settings for the SovereignEG planner adapter."""

    model: str = DEFAULT_SOVEREIGNEG_MODEL
    request_timeout_seconds: float = 30.0
    max_retries: int = 1
    max_tokens: int = 4096

    def __post_init__(self):
        if not isinstance(self.model, str) or not self.model.strip() or len(self.model) > 128:
            raise ValueError("model must be a nonempty string of at most 128 characters")
        timeout = self.request_timeout_seconds
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 600:
            raise ValueError("request_timeout_seconds must be between 0 and 600 seconds")
        if isinstance(self.max_retries, bool) or not isinstance(self.max_retries, int) or not 0 <= self.max_retries <= 5:
            raise ValueError("max_retries must be an integer between 0 and 5")
        if isinstance(self.max_tokens, bool) or not isinstance(self.max_tokens, int) or not 256 <= self.max_tokens <= 32000:
            raise ValueError("max_tokens must be an integer between 256 and 32000")

    @property
    def worst_case_seconds(self) -> float:
        return float(self.request_timeout_seconds) * (self.max_retries + 1)

    def to_dict(self) -> dict[str, Any]:
        return {"model": self.model, "request_timeout_seconds": float(self.request_timeout_seconds),
                "max_retries": self.max_retries, "max_tokens": self.max_tokens}


def _openai_sdk():
    try:
        import openai
    except ImportError:
        return None
    return openai


def _new_client(api_key: str, config: SovereignEGPlannerConfig, sdk=None):
    sdk = _openai_sdk() if sdk is None else sdk
    if sdk is None:
        return None
    http_client, permitted = guarded_http_client(sdk, float(config.request_timeout_seconds))
    client = sdk.OpenAI(api_key=api_key, base_url=SOVEREIGNEG_BASE_URL,
                        timeout=float(config.request_timeout_seconds), max_retries=config.max_retries,
                        **({"http_client": http_client} if http_client is not None else {}))
    permitted.append(recipient_address(client, SOVEREIGNEG_BASE_URL))
    # The library would add OPENAI_ORG_ID and OPENAI_PROJECT_ID as headers. They belong to another company's account.
    for name in ("organization", "project"):
        if getattr(client, name, None) is not None:
            setattr(client, name, None)
    return client


def _classify_exception(exc: BaseException) -> ProviderError:
    if isinstance(exc, ProviderError):
        return exc
    if credential_was_stopped(exc):
        return ProviderError("provider_secret_blocked")
    sdk = _openai_sdk()
    if sdk is not None:
        if isinstance(exc, getattr(sdk, "APITimeoutError", ())):
            return ProviderTimeoutError()
        if isinstance(exc, tuple(item for item in (getattr(sdk, "AuthenticationError", None),
                                                    getattr(sdk, "PermissionDeniedError", None))
                                 if isinstance(item, type))):
            return ProviderAuthenticationError()
        if isinstance(exc, getattr(sdk, "RateLimitError", ())):
            return ProviderRateLimitedError()
        if isinstance(exc, getattr(sdk, "APIConnectionError", ())):
            return ProviderConnectionError()
        if isinstance(exc, getattr(sdk, "APIStatusError", ())):
            return ProviderError("provider_error")
    if isinstance(exc, TimeoutError):
        return ProviderTimeoutError()
    if isinstance(exc, (ConnectionError, OSError)):
        return ProviderConnectionError()
    return ProviderError("provider_error")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


class SovereignEGPlannerProvider:
    """OpenAI-compatible client adapter with strict local proposal validation."""

    provider_name = "sovereigneg"

    def __init__(self, config: SovereignEGPlannerConfig | None = None, *, client: Any = None):
        self.config = config or SovereignEGPlannerConfig()
        if not isinstance(self.config, SovereignEGPlannerConfig):
            raise TypeError("config must be a SovereignEGPlannerConfig")
        if client is None:
            key = os.environ.get(SOVEREIGNEG_API_KEY_ENV)
            if not isinstance(key, str) or not key.strip():
                raise RuntimeError("SovereignEG API credentials are not configured")
            try:
                client = _new_client(key, self.config)
            except Exception:
                raise RuntimeError("SovereignEG client is unavailable") from None
            if client is None:
                raise RuntimeError("SovereignEG provider requires the optional 'sovereigneg' extra")
        self._client = client

    @property
    def recipient_url(self) -> str:
        return recipient_address(self._client, SOVEREIGNEG_BASE_URL)

    def describe(self) -> dict[str, Any]:
        """Return non-secret provider settings for status displays."""
        return {"provider": self.provider_name, **self.config.to_dict()}

    def propose(self, request: PlanningRequest) -> PlanProposal:
        if not isinstance(request, PlanningRequest):
            raise TypeError("request must be a PlanningRequest")
        if not request.candidates:
            return PlanProposal(())
        try:
            response = self._client.chat.completions.create(
                model=self.config.model,
                messages=[{"role": "system", "content": _SYSTEM_PROMPT},
                          {"role": "user", "content": json.dumps(request.to_dict(), sort_keys=True,
                                                                   separators=(",", ":"))}],
                max_tokens=self.config.max_tokens,
                stream=False,
            )
        except Exception as exc:
            raise _classify_exception(exc) from None
        return self._parse(response)

    @staticmethod
    def _parse(response: Any) -> PlanProposal:
        try:
            choices = response.choices
            if not isinstance(choices, (tuple, list)) or len(choices) != 1:
                raise ProviderResponseError()
            choice = choices[0]
            message = choice.message
            if getattr(message, "refusal", None) or choice.finish_reason in ("content_filter", "refusal"):
                raise ProviderRefusedError()
            if choice.finish_reason != "stop":
                raise ProviderResponseError()
            text = message.content
            if not isinstance(text, str) or not text or len(text) > _MAX_RESPONSE_CHARS:
                raise ProviderResponseError()
            return PlanProposal.from_dict(json.loads(text, object_pairs_hook=_unique_object))
        except ProviderError:
            raise
        except Exception:
            raise ProviderResponseError() from None


def provider_from_environment(environ: Mapping[str, str], config: SovereignEGPlannerConfig,
                              *, client: Any = None, sdk=None):
    """Return ``(provider, safe_error_code)``; no key is returned or serialized."""
    key = environ.get(SOVEREIGNEG_API_KEY_ENV)
    if not isinstance(key, str) or not key.strip():
        return None, "missing_api_key"
    if client is None:
        try:
            client = _new_client(key, config, sdk=sdk)
        except Exception:
            return None, "provider_client_unavailable"
        if client is None:
            return None, "provider_client_unavailable"
    try:
        return SovereignEGPlannerProvider(config, client=client), None
    except Exception:
        return None, "provider_client_unavailable"
