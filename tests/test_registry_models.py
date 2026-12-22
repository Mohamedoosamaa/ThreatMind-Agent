import pytest

from treatmind_security_engine.registry.models import SafetyClassification, ToolCategory, ToolDefinition


def test_tool_definition_validates_and_round_trips_without_registering_tools():
    tool = ToolDefinition("scanner.nmap", "Nmap", "Safe bounded scan", ToolCategory.RED_TEAM,
                          ("network",), ("scan.safe",), SafetyClassification.SAFE_READ_ONLY,
                          ("python-nmap", "nmap"), (), 60, 120)
    assert tool.to_dict()["category"] == "red_team"
    assert ToolDefinition.from_dict(tool.to_dict()) == tool
    assert ToolCategory.BLUE_TEAM.value == "blue_team"
    with pytest.raises(TypeError):
        ToolDefinition("x", "X", "desc", "blue_team", ("network",), ("inspect",), SafetyClassification.RESTRICTED)


def test_tool_definition_rejects_bad_ids_and_timeouts():
    with pytest.raises(ValueError):
        ToolDefinition("../nmap", "Nmap", "desc", ToolCategory.RED_TEAM, ("network",), ("scan",), SafetyClassification.SAFE_READ_ONLY)
    with pytest.raises(ValueError, match="timeouts"):
        ToolDefinition("tool", "Tool", "desc", ToolCategory.ANALYSIS, ("file",), ("inspect",), SafetyClassification.SAFE_READ_ONLY, default_timeout_seconds=90, maximum_timeout_seconds=20)
