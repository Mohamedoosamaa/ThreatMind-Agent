"""Immutable event contracts and the central persistent event log."""

from .models import AgentEvent, EventSeverity, EventType

__all__ = ["AgentEvent", "EventSeverity", "EventService", "EventType"]


def __getattr__(name):
    # Loaded on demand: the service depends on the agent package, which imports the models above.
    if name == "EventService":
        from .service import EventService
        return EventService
    raise AttributeError(name)
