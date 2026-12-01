import subprocess
import sys

import pytest

from apnawin.services.apk_tool import run_apkanalyzer


def test_runner_captures_bounded_output_from_both_streams():
    output = run_apkanalyzer(
        sys.executable,
        ["-c", "import sys; print('ok'); print('diagnostic', file=sys.stderr)"],
        5,
        1024,
        "failed",
        "timed out",
        "too large",
    )
    assert output.replace(b"\r\n", b"\n") == b"ok\n"


def test_runner_terminates_process_when_stdout_exceeds_limit():
    with pytest.raises(RuntimeError, match="too large"):
        run_apkanalyzer(
            sys.executable,
            ["-c", "import sys; sys.stdout.write('x' * 2000000)"],
            5,
            1024,
            "failed",
            "timed out",
            "too large",
        )


def test_runner_terminates_process_when_stderr_exceeds_limit():
    with pytest.raises(RuntimeError, match="too large"):
        run_apkanalyzer(
            sys.executable,
            ["-c", "import sys; sys.stderr.write('x' * 2000000)"],
            5,
            1024,
            "failed",
            "timed out",
            "too large",
        )


def test_runner_enforces_timeout():
    with pytest.raises(RuntimeError, match="timed out"):
        run_apkanalyzer(
            sys.executable,
            ["-c", "import time; time.sleep(10)"],
            0.1,
            1024,
            "failed",
            "timed out",
            "too large",
        )


def test_runner_sanitizes_nonzero_exit():
    with pytest.raises(RuntimeError, match="safe failure"):
        run_apkanalyzer(
            sys.executable,
            ["-c", "import sys; print('secret', file=sys.stderr); sys.exit(4)"],
            5,
            1024,
            "safe failure",
            "timed out",
            "too large",
        )


@pytest.mark.parametrize("timeout", [True, False, 0, -1, float("nan"), float("inf"), 31, 10**1000, "5"])
def test_runner_rejects_invalid_timeout_before_starting_process(timeout, monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda *args, **kwargs: pytest.fail("invalid timeout must be rejected before spawn"),
    )
    with pytest.raises(ValueError, match="finite positive number"):
        run_apkanalyzer(
            sys.executable, ["-c", "pass"], timeout, 1024,
            "failed", "timed out", "too large",
        )


@pytest.mark.parametrize("limit", [True, False, 0, -1, 1.5, "1024"])
def test_runner_requires_positive_integer_output_limit(limit, monkeypatch):
    monkeypatch.setattr(
        subprocess,
        "Popen",
        lambda *args, **kwargs: pytest.fail("invalid output limit must be rejected before spawn"),
    )
    with pytest.raises(ValueError, match="positive integer"):
        run_apkanalyzer(
            sys.executable, ["-c", "pass"], 1, limit,
            "failed", "timed out", "too large",
        )


def test_runner_enforces_one_aggregate_limit_for_stdout_and_stderr():
    script = (
        "import sys; "
        "sys.stdout.write('o' * 700); sys.stdout.flush(); "
        "sys.stderr.write('e' * 700); sys.stderr.flush()"
    )
    with pytest.raises(RuntimeError, match="too large"):
        run_apkanalyzer(
            sys.executable,
            ["-c", script],
            5,
            1024,
            "failed",
            "timed out",
            "too large",
        )


@pytest.mark.skipif(__import__("os").name != "posix", reason="POSIX process-group behavior")
def test_runner_terminates_descendant_holding_output_pipe_after_parent_exit():
    script = (
        "import subprocess,sys; "
        "subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)']); "
        "print('parent-exited')"
    )
    import time
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="timed out"):
        run_apkanalyzer(
            sys.executable, ["-c", script], 0.2, 1024,
            "failed", "timed out", "too large",
        )
    assert time.monotonic() - started < 3.0


@pytest.mark.skipif(__import__("os").name != "posix", reason="POSIX process-group behavior")
def test_runner_kills_descendant_processes_on_timeout():
    script = (
        "import subprocess,sys,time; "
        "subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)']); "
        "time.sleep(10)"
    )
    import time
    started = time.monotonic()
    with pytest.raises(RuntimeError, match="timed out"):
        run_apkanalyzer(
            sys.executable, ["-c", script], 0.2, 1024,
            "failed", "timed out", "too large",
        )
    assert time.monotonic() - started < 3.0


@pytest.mark.skipif(__import__("os").name != "posix", reason="POSIX process-group behavior")
def test_runner_timeout_does_not_wait_for_descendant_that_escaped_process_group(tmp_path):
    import os
    import signal
    import time

    pid_file = tmp_path / "escaped-child.pid"
    script = (
        "import subprocess,sys,time; "
        "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)'],"
        "start_new_session=True); "
        "open(sys.argv[1],'w').write(str(child.pid)); "
        "time.sleep(10)"
    )
    started = time.monotonic()
    try:
        with pytest.raises(RuntimeError, match="timed out"):
            run_apkanalyzer(
                sys.executable, ["-c", script, str(pid_file)], 0.2, 1024,
                "failed", "timed out", "too large",
            )
        assert time.monotonic() - started < 3.0
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text(encoding="ascii")), signal.SIGKILL)
            except (OSError, ValueError):
                pass


@pytest.mark.skipif(__import__("os").name != "posix", reason="POSIX process-group behavior")
def test_runner_returns_when_parent_exits_and_escaped_child_holds_pipe(tmp_path):
    import os
    import signal
    import time

    pid_file = tmp_path / "escaped-child-after-parent.pid"
    script = (
        "import subprocess,sys; "
        "child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)'],"
        "start_new_session=True); "
        "open(sys.argv[1],'w').write(str(child.pid)); "
        "print('parent-exited')"
    )
    started = time.monotonic()
    try:
        with pytest.raises(RuntimeError, match="timed out"):
            run_apkanalyzer(
                sys.executable, ["-c", script, str(pid_file)], 0.2, 1024,
                "failed", "timed out", "too large",
            )
        assert time.monotonic() - started < 3.0
    finally:
        if pid_file.exists():
            try:
                os.kill(int(pid_file.read_text(encoding="ascii")), signal.SIGKILL)
            except (OSError, ValueError):
                pass
