"""What the chain notices, what only a checkpoint notices, and what nothing notices."""
import json
import shutil
import sqlite3

import pytest

from treatmind_security_engine.policy import AuditError, AuditLog
from treatmind_security_engine.policy.audit_cli import main


def fill(path, count=5, word="x"):
    with AuditLog(path) as log:
        for number in range(count):
            log.decision({"operation": f"{word}.{number}"})


def tamper(path, *statements):
    connection = sqlite3.connect(path)
    for name, in connection.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
        connection.execute(f"DROP TRIGGER {name}")
    for statement in statements:
        connection.execute(statement)
    connection.commit()
    connection.close()


CHANGED = "UPDATE audit_log SET record_json=replace(record_json,'x.2','y.2') WHERE seq=3"


@pytest.mark.parametrize("name,statement,chain,checkpoint", [
    ("changed", CHANGED, "chain broken", "chain broken"),
    ("removed from the middle", "DELETE FROM audit_log WHERE seq=3", "chain broken", "chain broken"),
    ("cut off at the end", "DELETE FROM audit_log WHERE seq>3", "matches", "records missing")])
def test_changes(tmp_path, name, statement, chain, checkpoint):
    path = tmp_path / "audit.db"
    fill(path)
    with AuditLog(path) as log:
        before = log.checkpoint()
        log.backup(tmp_path / "backup.db")
    tamper(path, statement)
    with AuditLog(path) as log:
        assert log.check_chain() == chain and log.verify_checkpoint(before) == checkpoint
        assert log.verify_backup(tmp_path / "backup.db") != "matches"


def test_a_complete_replacement_is_noticed_only_with_a_checkpoint(tmp_path):
    fill(tmp_path / "audit.db")
    with AuditLog(tmp_path / "audit.db") as log:
        before = log.checkpoint()
    fill(tmp_path / "other.db", word="invented")
    for item in tmp_path.glob("audit.db*"):
        item.unlink()
    shutil.copy(tmp_path / "other.db", tmp_path / "audit.db")
    with AuditLog(tmp_path / "audit.db") as log:
        assert log.check_chain() == "matches"  # the new chain is valid in itself
        assert log.verify_checkpoint(before) == "another database"


def test_a_replacement_that_keeps_the_identity_is_noticed_too(tmp_path):
    fill(tmp_path / "audit.db")
    with AuditLog(tmp_path / "audit.db") as log:
        before, identity = log.checkpoint(), log.database_id
    fill(tmp_path / "other.db", word="invented")
    tamper(tmp_path / "other.db", f"UPDATE audit_meta SET value='{identity}' WHERE name='database_id'")
    with AuditLog(tmp_path / "other.db") as log:
        assert log.check_chain() == "matches" and log.verify_checkpoint(before) == "records changed"


def test_later_records_do_not_disturb_a_checkpoint(tmp_path):
    fill(tmp_path / "audit.db")
    with AuditLog(tmp_path / "audit.db") as log:
        before = log.checkpoint()
        log.decision({"operation": "later.one"})
        assert log.verify_checkpoint(before) == "matches"
        assert set(before) == {"format", "database_id", "records", "last_hash", "time", "treatmind"}  # no target, no finding, no credential


def test_a_key_protects_the_checkpoint(tmp_path):
    fill(tmp_path / "audit.db")
    with AuditLog(tmp_path / "audit.db") as log:
        value = log.checkpoint(b"k" * 32)
        assert log.verify_checkpoint(value, b"k" * 32) == "matches"
        forged = {**value, "records": 3}
        for item, key in ((forged, b"k" * 32), (value, b"o" * 32)):
            try:
                assert log.verify_checkpoint(item, key) != "matches"
            except AuditError:
                pass


def test_the_automatic_checkpoint(tmp_path):
    with AuditLog(tmp_path / "audit.db", checkpoint_file=tmp_path / "points") as log:
        log.decision({"operation": "x.y"})
        log.write_automatic_checkpoint()
        log.write_automatic_checkpoint()
        assert log.checkpoint_error is None and len((tmp_path / "points").read_text().splitlines()) == 2
        log.checkpoint_file = tmp_path / "missing" / "points"
        log.write_automatic_checkpoint()
        assert "could not be written" in log.checkpoint_error
        log.decision({"operation": "x.z"})  # nothing stops


def test_the_command(tmp_path, capsys):
    path = tmp_path / "audit.db"
    fill(path)
    database = ["--database", str(path)]
    assert main([*database, "checkpoint", "--output", str(tmp_path / "point.json")]) == 0
    assert main([*database, "backup", "--output", str(tmp_path / "copy.db")]) == 0
    assert main([*database, "verify", "--checkpoint", str(tmp_path / "point.json")]) == 0
    assert main([*database, "verify", "--backup", str(tmp_path / "copy.db")]) == 0
    assert json.loads((tmp_path / "point.json").read_text())["records"] == 5
    capsys.readouterr()
    tamper(path, "DELETE FROM audit_log WHERE seq>3")
    assert main([*database, "verify", "--checkpoint", str(tmp_path / "point.json")]) != 0
    assert "records missing" in capsys.readouterr().out
