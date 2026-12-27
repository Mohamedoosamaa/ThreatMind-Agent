"""One manifest: the catalog, the availability checks, pyproject.toml and the settings read it."""
import hashlib
import json
import re
from pathlib import Path

import pytest

from treatmind_security_engine.core.credentials import CREDENTIAL_VARIABLES
from treatmind_security_engine.registry import build_platform_tool_registry
from treatmind_security_engine.registry import dependency_manifest as m
from treatmind_security_engine.registry.platform_catalog import TOOL_PROFILES, platform_probes

ROOT = Path(__file__).resolve().parents[1]
# Taken from the catalog before its package, program and setting names moved into the manifest. Since then, one value was changed
# on purpose: the longest time for Nmap, from 360 to 1860 seconds, because its own limit may be up to 1800.
DEFINITIONS_BEFORE = "57eccfac7eb391f10cf6b2925e7e75e874f447e1ecc3dd698c9fb66a437e7adc"


def facts():
    value = {}
    for item in build_platform_tool_registry().definitions():
        profile, probe, definition = TOOL_PROFILES[item.tool_id], platform_probes()[item.tool_id], item.to_dict()
        for key in ("supported_target_types",):
            definition[key] = sorted(definition[key])
        value[item.tool_id] = [definition, profile.team.value, profile.function, profile.integration, profile.distribution, profile.executables,
                               profile.configuration, profile.credentials, profile.optional_configuration, profile.network, profile.platforms, profile.notes,
                               probe.packages, probe.executables, probe.configuration, probe.credentials]
    return value


def test_the_move_changed_no_tool_definition():
    value = facts()
    assert len(value) == 62 == len(m.TOOLS)
    assert hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest() == DEFINITIONS_BEFORE


def test_every_name_in_the_manifest_is_explained():
    for needs in m.TOOLS.values():
        for module in needs.modules:
            assert m.package_of(module)
        assert set(needs.programs) <= set(m.PROGRAMS)
        assert set(needs.configuration) | set(needs.credentials) <= set(m.SETTINGS), needs.tool_id
        assert all(m.SETTINGS[name].kind == "credential" for name in needs.credentials)
        assert needs.distribution is None or needs.distribution.lower() in m.PACKAGES
    credentials = {item.name for item in m.SETTINGS.values() if item.kind == "credential"}
    assert credentials <= set(CREDENTIAL_VARIABLES)  # each one has a row that says where it may go


def test_every_package_belongs_to_a_group_and_every_tool_to_a_team_group():
    grouped = {item.name for item in m.group_packages(m.GROUPS)}
    assert grouped == {item.name for item in m.PACKAGES.values() if item.environment == "main"}
    red, blue = ({item.name for item in m.group_packages([name])} for name in ("red-team", "blue-team"))
    programs = {name for group in m.GROUPS.values() for name in group.programs}
    built_in = {name for group in m.GROUPS.values() for name in group.built_in}
    for name, needs in m.TOOLS.items():
        packages = {m.package_of(module).name for module in needs.modules}
        team = TOOL_PROFILES[name].team.value
        if team == "blue":
            assert packages <= blue, name
        elif name != "netifaces":
            assert packages <= red, name
        assert needs.modules or set(needs.programs) & programs or name in built_in, name


def test_group_names_and_closures():
    assert m.group_name("blue_team_malware") == "blue-team-malware"
    assert {item.name for item in m.group_closure(["blue"])} >= {"blue-team", "blue-team-siem", "blue-team-cryptography"}
    assert "netifaces" not in {item.name for item in m.group_packages(["all"])}
    with pytest.raises(ValueError, match="unknown group"):
        m.group_name("everything")


def test_pyproject_is_written_from_the_manifest():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert m.update_pyproject(text) == text, "run: python -m treatmind_security_engine.registry.dependency_manifest --write"


def test_requirement_files_only_point_to_groups():
    files = sorted(ROOT.glob("requirements*.txt"))
    assert len(files) == 7
    for path in files:
        line, = path.read_text(encoding="utf-8").splitlines()
        match = re.fullmatch(r"\.(?:\[([a-z,-]+)\])?", line)
        assert match and all(name in m.GROUPS for name in (match[1] or "core").split(",")), path.name


def test_mitmproxy_is_offered_only_where_it_can_be_installed():
    """With it, pip install ".[all]" had no solution on Python 3.10 and 3.11."""
    from treatmind_security_engine.dependencies.compatibility import split_by_python
    for python, offered in (((3, 10), False), ((3, 11), False), ((3, 12), True), ((3, 13), True)):
        fits, _ = split_by_python(m.group_packages(["all"]), python)
        assert ("mitmproxy" in {item.name for item in fits}) is offered
