"""Defensive (Blue Team) analysis adapters.

They read evidence the operator supplies, inspect the local host, or query a
service the operator configured. None of them attacks or modifies a target.
"""
from . import detection, forensics, intelligence, malware, posture

BLUE_TEAM_SCANNERS = (*malware.SCANNERS, *detection.SCANNERS, *intelligence.SCANNERS,
                      *forensics.SCANNERS, *posture.SCANNERS)


# Target types that only the defensive adapters understand.
DEFENSIVE_TARGET_TYPES = frozenset({"artifact", "log", "config", "manifest", "certificate", "memory", "directory", "host"})


def register_blue_team_plugins(plugin_manager):
    for scanner in BLUE_TEAM_SCANNERS:
        plugin_manager.register(scanner)
    return plugin_manager
