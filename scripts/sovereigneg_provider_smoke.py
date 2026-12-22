#!/usr/bin/env python3
"""One opt-in, potentially billed SovereignEG provider check using synthetic data."""
from __future__ import annotations

import argparse
import os
import sys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirm-paid-call", action="store_true",
                        help="required acknowledgement for one potentially billed provider request")
    args = parser.parse_args(argv)
    if not args.confirm_paid_call:
        parser.error("refusing to contact SovereignEG without --confirm-paid-call")

    from treatmind_security_engine.agent.ai_providers import planner_provider_from_environment
    from treatmind_security_engine.agent.models import TargetReference
    from treatmind_security_engine.agent.providers import PlanCandidate, PlanningRequest, ProviderError
    from treatmind_security_engine.agent.sovereigneg_provider import SovereignEGPlannerProvider

    environment = dict(os.environ)
    environment["TREATMIND_PLANNER_PROVIDER"] = "sovereigneg"
    provider, settings = planner_provider_from_environment(environment)
    if not isinstance(provider, SovereignEGPlannerProvider):
        print(f"provider unavailable: {settings.configuration_error or 'provider_unavailable'}")
        return 2
    request = PlanningRequest(
        "assessment-sovereigneg-smoke", "Select only useful synthetic planning candidates",
        TargetReference("documentation-target", "network"), ("192.0.2.0/24",),
        (PlanCandidate("step-001", "netaddr", "analyze_network_range"),
         PlanCandidate("step-002", "dpkt", "parse_capture")),
    )
    try:
        proposal = provider.propose(request)
    except ProviderError as exc:
        print(f"provider call failed: {exc.reason_code}")
        return 1
    print(f"provider call succeeded; selected={list(proposal.selected_step_ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
