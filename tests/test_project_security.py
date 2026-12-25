"""Settings are documented, exceptions for packages are explained, and the workflows use fixed code."""
import json
import re
import sys
from datetime import date
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from audit_dependencies import compare, read_known  # noqa: E402

pytestmark = pytest.mark.skipif(not (ROOT / ".github").is_dir(), reason="needs the project folder")


def test_every_setting_in_the_code_is_in_the_example_file():
    text = (ROOT / ".env.example").read_text(encoding="utf-8")
    found = set()
    for path in (ROOT / "treatmind_security_engine").rglob("*.py"):
        found |= set(re.findall(r"[\"']((?:TREATMIND|ANTHROPIC|SOVEREIGNEG|SHODAN|CENSYS)_[A-Z0-9_]*[A-Z0-9])[\"']", path.read_text(encoding="utf-8")))
    assert len(found) > 60 and {name for name in found if not re.search(rf"\b{name}\b", text)} == set()


def test_the_example_file_contains_no_credential():
    from treatmind_security_engine.core.credentials import CREDENTIAL_VARIABLES
    lines = dict(line.split("=", 1) for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines() if line and not line.startswith("#"))
    assert {name: value for name, value in lines.items() if name in CREDENTIAL_VARIABLES and value} == {}


def test_actions_and_images_are_fixed_by_checksum():
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        text = path.read_text(encoding="utf-8")
        used = re.findall(r"uses:\s*(\S+)", text)
        assert used and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", item) for item in used), path.name
        assert all(re.search(r"@sha256:[0-9a-f]{64}", item) for item in re.findall(r"container:\s*(\S+)", text)), path.name
        assert text.count("persist-credentials: false") == text.count("actions/checkout@")
        assert re.search(r"(?m)^permissions:\n  contents: read$", text) and "pull_request_target" not in text


ENTRY = {"package": "sample", "ids": ["CVE-1", "GHSA-1"], "review_by": "2027-01-31", "reason": "A reason that is long enough to say something useful."}


def test_only_new_or_overdue_weaknesses_fail():
    today = date(2027, 1, 31)
    known, new = ("sample", "1.0", {"PYSEC-1", "GHSA-1"}), ("sample", "1.0", {"CVE-2"})
    assert compare([known, known], [ENTRY], today) == ([], [])
    problems, _ = compare([known, new, ("other", "2.0", {"CVE-1"})], [ENTRY], today)
    assert len(problems) == 2 and "CVE-2 is new" in problems[0] and problems[1].startswith("other 2.0")
    assert "was to be reviewed by 2027-01-31" in compare([known], [ENTRY], date(2027, 2, 1))[0][0]
    assert "no longer reported" in compare([], [ENTRY], today)[1][0]


def test_every_exception_is_complete_and_belongs_to_a_locked_package(tmp_path):
    locked = "".join(path.read_text(encoding="utf-8").lower() for path in (*(ROOT / "requirements" / "locks").glob("*.txt"), ROOT / "requirements" / "security-tools.txt"))
    for entry in read_known():
        assert re.search(rf"(?m)^{re.escape(entry['package'])}==", locked), entry["package"]
    (tmp_path / "x.json").write_text(json.dumps({"accepted": [{**ENTRY, "reason": "short"}]}))
    with pytest.raises(ValueError, match="incomplete"):
        read_known(tmp_path / "x.json")


def test_the_security_tools_are_never_part_of_an_installation():
    for path in (ROOT / "pyproject.toml", *ROOT.glob("requirements*.txt"), *(ROOT / "treatmind_security_engine").rglob("*.py")):
        assert "security-tools" not in path.read_text(encoding="utf-8"), path.name
