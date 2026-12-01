"""Run Android SDK APK Analyzer with bounded in-memory output capture."""
from __future__ import annotations

import math
import os
import signal
import subprocess
import threading
import time

_MAX_TIMEOUT_SECONDS = 30.0


def _terminate_process_tree(process: subprocess.Popen[bytes]) -> None:
    """Terminate the process group created for this analyzer invocation."""
    if os.name == "posix":
        try:
            os.killpg(process.pid, signal.SIGKILL)
            return
        except ProcessLookupError:
            return
        except OSError:
            pass
    elif os.name == "nt":
        try:
            process.send_signal(signal.CTRL_BREAK_EVENT)
            process.wait(timeout=0.5)
            return
        except subprocess.TimeoutExpired:
            pass
        except (OSError, ValueError, AttributeError):
            pass
    try:
        process.kill()
    except OSError:
        pass


def run_apkanalyzer(
    executable: str,
    args: list[str],
    timeout: float,
    max_output_bytes: int,
    failure_message: str,
    timeout_message: str,
    output_limit_message: str,
) -> bytes:
    """Capture stdout/stderr concurrently and terminate on timeout or output overflow."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or timeout <= 0
        or timeout > _MAX_TIMEOUT_SECONDS
        or not math.isfinite(timeout)
    ):
        raise ValueError("timeout must be a finite positive number")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
        raise ValueError("output limit must be a positive integer")
    try:
        process = subprocess.Popen(
            [executable, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=(os.name == "posix"),
            creationflags=(getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) if os.name == "nt" else 0),
        )
    except OSError as exc:
        raise RuntimeError("apkanalyzer could not be started") from exc

    overflow = threading.Event()
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    output_lock = threading.Lock()
    total_output_bytes = 0

    def drain(name: str, stream) -> None:
        nonlocal total_output_bytes
        buffer = buffers[name]
        try:
            while True:
                chunk = stream.read(64 * 1024)
                if not chunk:
                    return
                with output_lock:
                    if total_output_bytes + len(chunk) > max_output_bytes:
                        overflow.set()
                        exceeded = True
                    else:
                        buffer.extend(chunk)
                        total_output_bytes += len(chunk)
                        exceeded = False
                if exceeded:
                    _terminate_process_tree(process)
                    return
        finally:
            stream.close()

    readers = [
        threading.Thread(target=drain, args=("stdout", process.stdout), daemon=True),
        threading.Thread(target=drain, args=("stderr", process.stderr), daemon=True),
    ]
    for reader in readers:
        reader.start()

    deadline = time.monotonic() + timeout
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _terminate_process_tree(process)
        process.wait()
        for reader in readers:
            reader.join(timeout=1.0)
        # Reader threads are daemonized. A descendant that deliberately
        # escaped the analyzer's process group must not hold this call open.
        raise RuntimeError(timeout_message) from exc
    for reader in readers:
        reader.join(timeout=max(0.0, deadline - time.monotonic()))
    drain_timed_out = any(reader.is_alive() for reader in readers)
    if drain_timed_out:
        # A child process may have inherited stdout/stderr and kept a pipe
        # open after the direct analyzer process exited. Bound this drain too.
        _terminate_process_tree(process)
        for reader in readers:
            # Even if a child escaped the process group, never let an inherited
            # pipe keep this call blocked indefinitely.
            reader.join(timeout=1.0)
        raise RuntimeError(timeout_message)

    if overflow.is_set():
        raise RuntimeError(output_limit_message)
    if process.returncode != 0:
        raise RuntimeError(failure_message)
    return bytes(buffers["stdout"])
