"""Suite-wide test isolation, loaded automatically by pytest.

* A built-in network guard blocks every non-loopback connection and DNS lookup
  (see ``_network_guard.py``). No external plugin or environment is required.
* Hypothesis (pulled in by schemathesis) keeps its cache in a temporary
  directory instead of creating ``.hypothesis/`` in the working directory.
"""
from __future__ import annotations

import os
import shutil
import tempfile

import pytest

import _network_guard

_network_guard.install()

_HYPOTHESIS_DIR = tempfile.mkdtemp(prefix="treatmind-hypothesis-")
os.environ.setdefault("HYPOTHESIS_STORAGE_DIRECTORY", _HYPOTHESIS_DIR)
# The command line writes audit records by default. Tests must not write them into the working directory.
os.environ["TREATMIND_AUDIT_DATABASE"] = os.path.join(_HYPOTHESIS_DIR, "audit.db")


def pytest_unconfigure(config):
    shutil.rmtree(_HYPOTHESIS_DIR, ignore_errors=True)


@pytest.fixture(autouse=True)
def _fail_on_blocked_network_access(request):
    """Fail a test that attempted external access, even if the code swallowed the error."""
    _network_guard.clear_attempts()
    yield
    attempts = _network_guard.attempts()
    _network_guard.clear_attempts()
    if attempts and not request.node.get_closest_marker("expects_blocked_network"):
        pytest.fail("test attempted external network access:\n" + "\n".join(attempts), pytrace=False)


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "expects_blocked_network: the test deliberately triggers the network guard")
