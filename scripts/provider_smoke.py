#!/usr/bin/env python3
"""OPT-IN live check of the Claude planner provider. Makes ONE paid API call.

Never run by the test suite or CI. It requires the ``ai`` extra, credentials
resolved by the Anthropic SDK (``ant auth login`` or ``ANTHROPIC_API_KEY``), and
the explicit ``--confirm-paid-call`` flag. It sends only a synthetic planning
request (documentation-range target, three synthetic candidates) and prints the
planning source and reason code, never credentials or raw responses.
"""
from __future__ import annotations

import argparse
import sys


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--confirm-paid-call", action="store_true", help="required: acknowledge one billed request")
    parser.add_argument("--model", default=None)
    parser.add_argument("--timeout", type=float, default=30.0)
    args = parser.parse_args(argv)
    if not args.confirm_paid_call:
        parser.error("refusing to make a paid API call without --confirm-paid-call")
    from treatmind_security_engine.agent.ai_providers import (DEFAULT_CLAUDE_MODEL, ClaudePlannerConfig,
                                                              ClaudePlannerProvider)
    from treatmind_security_engine.agent.models import TargetReference
    from treatmind_security_engine.agent.providers import PlanCandidate, PlanningRequest, ProviderError
    request = PlanningRequest(
        "assessment-provider-smoke", "Identify open services on the authorized documentation range",
        TargetReference("smoke-target", "network"), ("192.0.2.0/24",),
        (PlanCandidate("step-001", "netaddr", "analyze_network_range"),
         PlanCandidate("step-002", "nmap", "service_discovery"),
         PlanCandidate("step-003", "dpkt", "parse_capture")))
    provider = ClaudePlannerProvider(ClaudePlannerConfig(model=args.model or DEFAULT_CLAUDE_MODEL,
                                                         request_timeout_seconds=args.timeout))
    try:
        proposal = provider.propose(request)
    except ProviderError as exc:
        print(f"provider call failed: {exc.reason_code}")
        return 1
    print(f"provider call succeeded; selected={list(proposal.selected_step_ids)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
