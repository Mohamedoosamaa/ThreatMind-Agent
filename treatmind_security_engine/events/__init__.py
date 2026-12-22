"""Immutable event envelope contracts; bus and persistence come later."""

from .models import AgentEvent, EventSeverity, EventType

__all__ = ["AgentEvent", "EventSeverity", "EventType"]
