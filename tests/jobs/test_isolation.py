import multiprocessing
import os
import time

import pytest

from fda_sbom.jobs.isolation import IsolationFailed, IsolationTimeout, run_isolated

import isolation_helpers as h


def _children() -> set[int]:
    """Pids whose parent is this process (the resource tracker is one and is long-lived)."""
    me = os.getpid()
    out = set()
    for entry in os.listdir("/proc"):
        if entry.isdigit():
            try:
                with open(f"/proc/{entry}/stat") as f:
                    fields = f.read().rsplit(")", 1)[1].split()
            except OSError:
                continue
            if int(fields[1]) == me:
                out.add(int(entry))
    return out


@pytest.fixture
def warm():
    """One successful run first, so the long-lived resource tracker is part of the baseline."""
    assert run_isolated(h.add, (1, 2), timeout_s=60, memory_mb=512) == 3
    return _children()


def test_result_comes_back_through_the_pipe():
    assert run_isolated(h.add, ("a", "b"), timeout_s=60, memory_mb=512) == "ab"


def test_function_runs_in_another_process():
    assert run_isolated(h.child_pid, (), timeout_s=60, memory_mb=512) != os.getpid()


def test_timeout_raises_and_kills_the_child_without_leftovers(warm):
    start = time.monotonic()
    with pytest.raises(IsolationTimeout, match="^isolated task timed out$"):
        run_isolated(h.sleep_forever, (), timeout_s=1.0, memory_mb=512)
    assert time.monotonic() - start < 15
    assert multiprocessing.active_children() == [] or all(
        p.name == "resource_tracker" for p in multiprocessing.active_children())
    assert _children() == warm


@pytest.mark.slow
def test_a_child_that_ignores_sigterm_is_killed_after_the_grace_period(warm):
    start = time.monotonic()
    with pytest.raises(IsolationTimeout):
        run_isolated(h.ignore_term_and_sleep, (), timeout_s=1.0, memory_mb=512)
    assert time.monotonic() - start < 20
    assert _children() == warm


@pytest.mark.slow
def test_cpu_bound_child_is_stopped_at_the_deadline(warm):
    with pytest.raises((IsolationTimeout, IsolationFailed)):
        run_isolated(h.spin, (), timeout_s=1.0, memory_mb=512)
    assert _children() == warm


def test_child_exceeding_the_memory_limit_fails_and_parent_is_unaffected(warm):
    import resource
    before = resource.getrlimit(resource.RLIMIT_AS)
    with pytest.raises(IsolationFailed, match="^isolated task failed$"):
        run_isolated(h.allocate, (400,), timeout_s=60, memory_mb=100)
    assert resource.getrlimit(resource.RLIMIT_AS) == before
    assert len(bytearray(50 * 1024 * 1024)) == 50 * 1024 * 1024
    assert _children() == warm


def test_a_run_within_the_memory_limit_succeeds():
    assert run_isolated(h.allocate, (20,), timeout_s=60, memory_mb=200) == 20 * 1024 * 1024


def test_child_exception_text_is_never_forwarded(capfd):
    with pytest.raises(IsolationFailed) as info:
        run_isolated(h.raise_canary, (), timeout_s=60, memory_mb=512)
    assert h.CANARY not in str(info.value) and h.CANARY not in repr(info.value)
    assert info.value.__cause__ is None and info.value.__context__ is None
    captured = capfd.readouterr()
    assert h.CANARY not in captured.out + captured.err


def test_hard_exit_of_the_child_is_a_failure(warm):
    with pytest.raises(IsolationFailed):
        run_isolated(h.exit_hard, (), timeout_s=60, memory_mb=512)
    assert _children() == warm


def test_result_over_32_mib_is_refused(warm):
    with pytest.raises(IsolationFailed):
        run_isolated(h.big_result, (33,), timeout_s=60, memory_mb=1024)
    assert _children() == warm


def test_result_just_under_the_cap_is_accepted():
    assert len(run_isolated(h.big_result, (31,), timeout_s=60, memory_mb=1024)) == 31 * 1024 * 1024


def test_a_result_that_needs_arbitrary_unpickling_is_refused():
    with pytest.raises(IsolationFailed):
        run_isolated(h.return_object, (), timeout_s=60, memory_mb=512)


def test_child_environment_is_minimal_and_holds_no_secrets(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-canary-secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-canary-two")
    keys, raw = run_isolated(h.read_env, (), timeout_s=60, memory_mb=512)
    assert set(keys) <= {"PATH", "LANG", "LC_ALL", "PYTHONHASHSEED"}
    assert "canary" not in raw and "API_KEY" not in raw  # not even in the initial environment block


def _gone(pid: int) -> bool:
    for _ in range(40):
        try:
            with open(f"/proc/{pid}/stat") as f:
                if f.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return True
        except OSError:
            return True
        time.sleep(0.05)
    return False


@pytest.mark.slow
def test_grandchild_holding_the_pipe_cannot_extend_the_timeout(tmp_path, warm):
    pid_file = tmp_path / "pid"
    start = time.monotonic()
    with pytest.raises(IsolationTimeout):
        run_isolated(h.sleep_with_grandchild, (str(pid_file),), timeout_s=1.0, memory_mb=512)
    assert time.monotonic() - start < 15
    assert _gone(int(pid_file.read_text()))
    assert _children() == warm


def test_a_finished_child_leaves_no_grandchild_behind(tmp_path, warm):
    pid_file = tmp_path / "pid"
    start = time.monotonic()
    assert run_isolated(h.return_with_grandchild, (str(pid_file),), timeout_s=30, memory_mb=512) == "done"
    assert time.monotonic() - start < 15  # not held up by the grandchild's copy of the pipe
    assert _gone(int(pid_file.read_text()))
    assert _children() == warm


def test_child_is_hardened_against_core_dumps():
    dumpable, core = run_isolated(h.hardening, (), timeout_s=60, memory_mb=512)
    assert dumpable == 0 and core == [1, 1]


def test_pipe_numbered_above_1023_still_works():
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard != resource.RLIM_INFINITY and hard < 1200:
        pytest.skip("hard descriptor limit too low")
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, 1500), hard))
    held = []
    try:
        held = [os.open(os.devnull, os.O_RDONLY) for _ in range(1100)]
        assert max(held) > 1023
        assert run_isolated(h.add, (1, 2), timeout_s=60, memory_mb=512) == 3
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


_HARNESS = """
import sys
sys.path[:0] = [sys.argv[1], sys.argv[2]]
import isolation_helpers as h
from fda_sbom.jobs.isolation import run_isolated
run_isolated(h.write_pid_and_sleep, (sys.argv[3],), timeout_s=600, memory_mb=512)
"""


@pytest.mark.slow
def test_child_dies_when_its_parent_is_killed(tmp_path):
    import signal
    import subprocess
    import sys
    pid_file = tmp_path / "pid"
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    harness = subprocess.Popen([sys.executable, "-c", _HARNESS, os.path.join(root, "src"),
                                os.path.dirname(os.path.abspath(__file__)), str(pid_file)])
    try:
        for _ in range(200):
            if pid_file.exists() and pid_file.read_text():
                break
            time.sleep(0.05)
        pid = int(pid_file.read_text())
        harness.send_signal(signal.SIGKILL)
        harness.wait()
        assert _gone(pid)
    finally:
        harness.kill()
        harness.wait()


def test_child_that_finds_its_parent_already_gone_exits_without_running_the_task(monkeypatch):
    from fda_sbom.jobs import isolation
    monkeypatch.setattr(isolation.os, "getpid", lambda: 1)  # the ppid the child is told to expect
    with pytest.raises(IsolationFailed, match="^isolated task failed$"):
        run_isolated(h.add, (1, 2), timeout_s=60, memory_mb=512)
