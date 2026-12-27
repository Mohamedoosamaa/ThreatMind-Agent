"""The execution log: real lines in the right order, without secrets, stored, streamed and downloadable."""
import os
import sys
import time
from time import monotonic

import pytest

from test_platform_api import Stream, board, call, dashboard, log_request  # noqa: F401  (board is a fixture)

from treatmind_security_engine.core.base_scanner import BaseScanner
from treatmind_security_engine.core.execution_monitor import clean_line, listening, run_program, shown_command
from treatmind_security_engine.core.isolation import ScannerDeadline, run_scan_isolated
from treatmind_security_engine.core.result import ExecutionStatus, ToolExecution

def wait_state(board, identifier):  # noqa: F811
    return board.controller.wait(identifier, 60)


SECRET = "sEcretValue" + "12345"


def lines(board, assessment_id, **query):
    collected, after = [], 0
    while True:
        status, page = call(board, f"/api/v1/assessments/{assessment_id}/console?after={after}&limit={query.get('limit', 1000)}")
        assert status == 200
        collected += page["items"]
        after = page["next_after"]
        if not page["more"]:
            return collected


@pytest.fixture(scope="module")
def finished(board):  # noqa: F811
    status, body = call(board, "/api/v1/assessments", log_request())
    assert status == 202, body
    wait_state(board, body["assessment_id"])
    return body["assessment_id"]


def test_the_log_tells_the_whole_story_in_order(board, finished):  # noqa: F811
    items = lines(board, finished)
    texts = [item["text"] for item in items]
    order = ["Target: auth.log", "Assessment created", "Checking the target", "Target accepted", "Building the plan", "Selected: log-analysis", "Plan ready", "Execution started", "Starting ", "Coverage ", "Assessment completed"]
    places = [next(index for index, text in enumerate(texts) if text.startswith(start)) for start in order]
    assert places == sorted(places)
    assert [item["line_id"] for item in items] == sorted({item["line_id"] for item in items})
    assert {item["kind"] for item in items} <= {"info", "success", "warning", "error", "command", "output"}
    assert any(item["tool_id"] == "log-analysis" and item["text"].startswith("Finding:") for item in items)
    assert not [text for text in texts if str(board.evidence) in text]  # no folders of this computer


def test_the_log_is_read_in_pages_without_gaps(board, finished):  # noqa: F811
    assert lines(board, finished, limit=3) == lines(board, finished)
    assert call(board, "/api/v1/assessments/assessment-unknown/console")[0] == 404
    for wrong in ("after=-1", "limit=0", "limit=99999", "command=ls", "after=x"):
        assert call(board, f"/api/v1/assessments/{finished}/console?{wrong}")[0] == 400


def test_the_log_can_be_downloaded_but_accepts_nothing(board, finished):  # noqa: F811
    status, content = call(board, f"/api/v1/assessments/{finished}/console/log")
    assert status == 200 and b"Execution started." in content and content.count(b"\n") >= len(lines(board, finished))
    assert call(board, f"/api/v1/assessments/{finished}/console/log", headers={"Authorization": "Bearer wrong"})[0] == 401
    assert call(board, f"/api/v1/assessments/{finished}/console", {"command": "ls"})[0] in (404, 405)


def test_the_stream_announces_new_lines(board):  # noqa: F811
    with Stream(board) as stream:
        stream.until(lambda item: item[0] == "ready")
        identifier = call(board, "/api/v1/assessments", log_request())[1]["assessment_id"]
        kind, data, _ = stream.until(lambda item: item[0] == "console" and identifier in item[1]["assessments"])[-1]
        assert isinstance(data["assessments"][identifier], int) and set(data) == {"assessments"}
        wait_state(board, identifier)


# ---- secrets
@pytest.mark.parametrize("text", [f"Authorization: Bearer {SECRET}", f"password={SECRET}", f"api_key: {SECRET}", f"https://user:{SECRET}@example.test/"])
def test_secrets_never_reach_a_line(text):
    assert SECRET not in clean_line(text)


@pytest.mark.parametrize("arguments", [["tool", "--password", SECRET], ["tool", f"--api-key={SECRET}"], ["tool", "-H", f"Authorization: Bearer {SECRET}"]])
def test_secrets_never_reach_a_shown_command(arguments):
    assert SECRET not in shown_command(arguments) and shown_command(arguments).startswith("tool")


def test_control_characters_are_removed():
    assert clean_line("a\x1b[31mred\x00\x07\r\n") == "a[31mred"


def test_the_shown_command_is_the_one_that_ran():
    heard, arguments = [], [sys.executable, "-c", "import sys; print(sys.argv[1]); print('oh', file=sys.stderr)", "two words"]
    with listening(heard.append):
        done = run_program(arguments, timeout=30, env=dict(os.environ))
    assert done.stdout.strip() == "two words" and heard[0].kind == "command" and heard[0].text == shown_command(arguments) and '"two words"' in heard[0].text
    assert {(item.text, item.stream) for item in heard if item.kind == "output"} == {("two words", "stdout"), ("oh", "stderr")}
    assert heard[-1].data["exit_code"] == 0


# ---- a tool in its own process
class SpeakingScanner(BaseScanner):
    name = "speaking"
    supported_target_types = {"network"}
    script = "import time\nfor i in range(3): print('line', i, flush=True); time.sleep(.2)"
    timeout = 60

    def run_scan(self):
        run_program([sys.executable, "-c", self.script], timeout=self.timeout, env=dict(os.environ))
        return ToolExecution(self.name, ExecutionStatus.COMPLETED, "done")


class EndlessScanner(SpeakingScanner):
    script = "import os, time\nprint('pid', os.getpid(), flush=True)\ntime.sleep(120)"


class Monitor:
    def __init__(self, cancel_after=None):
        self.heard, self.cancel_after = [], cancel_after

    def receive(self, message):
        self.heard.append((monotonic(), message))

    def cancelled(self):
        return self.cancel_after is not None and any(message.text.startswith(self.cancel_after) for _, message in self.heard)


def test_lines_arrive_while_the_tool_still_runs():
    monitor = Monitor()
    result = run_scan_isolated(SpeakingScanner(), ScannerDeadline(60), monitor=monitor)
    moments = [moment for moment, message in monitor.heard if message.kind == "output"]
    assert result.status is ExecutionStatus.COMPLETED and len(moments) == 3
    assert moments[-1] - moments[0] > 0.25  # not delivered together at the end


def _alive(pid):
    if sys.platform == "win32":
        import subprocess
        return str(pid) in subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
    try:
        with open(f"/proc/{pid}/stat") as stream:
            return stream.read().rpartition(")")[2].split()[0] != "Z"
    except OSError:
        try:
            os.kill(pid, 0)
        except OSError:
            return False
        return sys.platform != "linux"


def test_cancelling_stops_the_tool_and_its_program():
    monitor, started = Monitor(cancel_after="pid"), monotonic()
    result = run_scan_isolated(EndlessScanner(), ScannerDeadline(100), monitor=monitor)
    assert result.status is ExecutionStatus.FAILED and result.details["cancelled"] is True and result.details["timed_out"] is False
    assert monotonic() - started < 40
    pid = int(next(message.text for _, message in monitor.heard if message.text.startswith("pid")).split()[1])
    end = monotonic() + 10
    while _alive(pid) and monotonic() < end:
        time.sleep(0.1)
    assert not _alive(pid)


def test_a_listener_that_fails_changes_nothing():
    class Broken(Monitor):
        def receive(self, message):
            raise RuntimeError("x")
    assert run_scan_isolated(SpeakingScanner(), ScannerDeadline(60), monitor=Broken()).status is ExecutionStatus.COMPLETED


def test_lines_survive_a_restart(tmp_path):
    with dashboard(tmp_path) as first:
        identifier = call(first, "/api/v1/assessments", log_request())[1]["assessment_id"]
        wait_state(first, identifier)
        before = lines(first, identifier)
    with dashboard(tmp_path) as second:
        assert [item["text"] for item in lines(second, identifier)][:len(before)] == [item["text"] for item in before]
        # A report can still be made, from the stored result.
        status, body = call(second, f"/api/v1/assessments/{identifier}/reports", {"format": "json"})
        assert status == 201, body
        assert call(second, f"/api/v1/assessments/{identifier}/reports/json")[1]["metadata"]["assessment_id"] == identifier
