"""Regression: an absent query string must not be rejected on any supported Python version."""
import pytest

from treatmind_security_engine.agent.web_dashboard import _parse_query


def test_absent_query_has_no_parameters():
    assert _parse_query("") == {}


def test_present_query_is_parsed():
    assert _parse_query("from=0&limit=25") == {"from": ["0"], "limit": ["25"]}


@pytest.mark.parametrize("raw", ["limit", "&", "limit=1&&from=2", "a=1&b"])
def test_malformed_query_is_still_rejected(raw):
    with pytest.raises(ValueError):
        _parse_query(raw)
