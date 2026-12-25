"""Files with assessment data are readable for their owner only, from the first moment on."""
import os
import sqlite3
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from _authorization import allowed
from treatmind_security_engine.agent.runtime import SQLiteAssessmentRepository, create_runtime
from treatmind_security_engine.core.private_files import open_private, private_database, private_directory
from treatmind_security_engine.engine import SecurityEngine
from treatmind_security_engine.policy import AuditLog
from treatmind_security_engine.reporting import ReportGenerator
from treatmind_security_engine.targets import LogTarget

pytestmark = pytest.mark.skipif(os.name != "posix", reason="Windows files keep the rights of their folder")


@pytest.fixture(autouse=True)
def permissive_default():
    previous = os.umask(0)  # the worst case: everybody may read and write what a program creates
    yield
    os.umask(previous)


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def modes(folder):
    return {path.name.split(".owner-")[0] + (".lock" if path.suffix == ".lock" else ""): mode(path) for path in Path(folder).iterdir()}


def test_a_new_runtime_database_and_its_side_files_are_private(tmp_path):
    for _ in range(2):  # the first start and a restart
        repository = SQLiteAssessmentRepository(tmp_path / "t.db", local_filesystem_confirmed=True)
        found = modes(tmp_path)
        assert {"t.db", "t.db-wal", "t.db-shm", "t.db.lock"} == set(found) and set(found.values()) == {0o600}
        repository.close()


def test_the_runtime_database_is_private_when_the_audit_log_is_elsewhere(tmp_path):
    with AuditLog(tmp_path / "audit" / "a.db") as audit:
        runtime = create_runtime(tmp_path / "runtime.db", audit=audit, local_filesystem_confirmed=True)
        try:
            assert mode(tmp_path / "runtime.db") == mode(tmp_path / "runtime.db-wal") == mode(tmp_path / "audit" / "a.db") == 0o600
            assert mode(tmp_path / "audit") == 0o700
        finally:
            runtime.repository.close()


def test_an_old_database_with_open_side_files_loses_the_rights_of_others(tmp_path):
    path = tmp_path / "old.db"
    writer = sqlite3.connect(path)
    writer.execute("PRAGMA journal_mode=WAL")
    writer.execute("CREATE TABLE notes(text)")
    writer.commit()
    assert mode(path) & 0o077 and mode(f"{path}-wal") & 0o077
    private_database(path)
    assert {mode(path), mode(f"{path}-wal"), mode(f"{path}-shm")} == {0o600}
    writer.execute("INSERT INTO notes VALUES('still works')")
    writer.commit()
    writer.close()


def test_a_link_leads_to_a_private_file_and_never_to_a_device(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link.db").symlink_to(tmp_path / "real" / "data.db")
    private_database(tmp_path / "link.db")
    assert mode(tmp_path / "real" / "data.db") == 0o600
    before = mode("/dev/null")
    private_database("/dev/null")
    open_private("/dev/null", restrict_existing=True).close()
    assert mode("/dev/null") == before


def test_folders_are_private_when_created_and_unchanged_when_present(tmp_path):
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o755)
    private_directory(shared / "one" / "two")
    assert mode(shared) == 0o755 and mode(shared / "one") == mode(shared / "one" / "two") == 0o700
    (shared / "file").write_text("x")
    with pytest.raises(FileExistsError):
        private_directory(shared / "file")


@pytest.mark.parametrize("kind", ["json", "html", "csv", "pdf"])
def test_reports_are_private_also_when_an_older_one_is_replaced(tmp_path, kind):
    if kind == "pdf":
        pytest.importorskip("reportlab")
    (tmp_path / "a.log").write_text("nothing to see\n")
    result = SecurityEngine().run_assessment(LogTarget(str(tmp_path / "a.log"), "log", [str(tmp_path)]), scanners=[], **allowed(tmp_path))
    path = ReportGenerator().generate(result, kind, tmp_path / "new" / "reports")
    assert mode(path) == 0o600 and mode(path.parent) == mode(path.parent.parent) == 0o700
    content = path.read_bytes()
    path.chmod(0o644)
    assert ReportGenerator().generate(result, kind, path.parent) == path and mode(path) == 0o600
    assert path.stat().st_size and (kind == "pdf" or path.read_bytes() == content)


def test_audit_backup_and_checkpoint_file_are_private(tmp_path):
    with AuditLog(tmp_path / "a.db", checkpoint_file=tmp_path / "points.jsonl") as log:
        log.write_automatic_checkpoint()
        log.backup(tmp_path / "copies" / "b.db")
    assert log.checkpoint_error is None
    assert mode(tmp_path / "points.jsonl") == mode(tmp_path / "copies" / "b.db") == 0o600 and mode(tmp_path / "copies") == 0o700


def test_command_line_output_is_private_but_a_file_chosen_by_the_operator_keeps_its_rights(tmp_path):
    (tmp_path / "a.log").write_text("Failed password for root from 192.0.2.1 port 22 ssh2\n")
    shared = tmp_path / "shared.json"
    shared.write_text("")
    shared.chmod(0o640)
    root = Path(__file__).resolve().parents[1]
    for name in ("new.json", "shared.json"):
        subprocess.run([sys.executable, "-m", "treatmind_security_engine.cli", "--target", "a.log", "--type", "log", "--scope", ".",
                        "--no-questions", "--audit-database", "audit.db", "--output", name], cwd=tmp_path, capture_output=True, timeout=60,
                       env={**os.environ, "PYTHONPATH": str(root)}, check=False)
        assert (tmp_path / name).read_text().startswith("{")
    assert mode(tmp_path / "new.json") == 0o600 and mode(shared) == 0o640
