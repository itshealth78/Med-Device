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
        run_isolated(h.sleep_forever, (), timeout_s=1.5, memory_mb=512)
    assert time.monotonic() - start < 15
    assert multiprocessing.active_children() == [] or all(
        p.name == "resource_tracker" for p in multiprocessing.active_children())
    assert _children() == warm


@pytest.mark.slow
def test_a_child_that_ignores_sigterm_is_killed_after_the_grace_period(warm):
    start = time.monotonic()
    with pytest.raises(IsolationTimeout):
        run_isolated(h.ignore_term_and_sleep, (), timeout_s=1.5, memory_mb=512)
    assert time.monotonic() - start < 20
    assert _children() == warm


def test_cpu_bound_child_is_stopped_at_the_deadline(warm):
    with pytest.raises((IsolationTimeout, IsolationFailed)):
        run_isolated(h.spin, (), timeout_s=1.5, memory_mb=512)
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
    assert info.value.__cause__ is None and info.value.__suppress_context__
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
