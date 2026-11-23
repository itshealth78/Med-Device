import io
import math
import multiprocessing
import os
import pickle
import resource
import threading
import time
from collections.abc import Callable

# Untrusted documents (PDF, XLSX, CSV) are parsed by libraries that can hang, exhaust memory
# or crash. They run in a spawned child (never forked: no inherited state, locks or
# descriptors) under resource limits; the parent kills it at the deadline. Messages are
# constant text: the child's traceback and exception text may carry customer content and are
# never forwarded.

TIMED_OUT = "isolated task timed out"
FAILED = "isolated task failed"
MAX_RESULT_BYTES = 32 * 1024 * 1024
KILL_GRACE_S = 2.0
_MIB = 1024 * 1024


class IsolationError(Exception):
    """Base for isolated-task failures."""


class IsolationTimeout(IsolationError):
    """The child did not finish within its time budget and was killed."""


class IsolationFailed(IsolationError):
    """The child crashed, ran out of memory, raised, or returned an unacceptable result."""


class _PlainUnpickler(pickle.Unpickler):
    """Accepts plain data only (str, bytes, numbers, None, list, tuple, dict, set): any
    request for a class or function, which is how an unpickle runs code, is refused."""

    def find_class(self, module, name):
        raise pickle.UnpicklingError(FAILED)


def _address_space_mib() -> int:
    try:
        with open("/proc/self/statm") as f:
            return int(f.read().split()[0]) * os.sysconf("SC_PAGE_SIZE") // _MIB
    except (OSError, ValueError, IndexError):
        return 0


def _child(send, func, args, memory_mb: int, cpu_s: int) -> None:
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, 2)  # nothing the child prints, tracebacks included, reaches our stderr
        # the budget is on top of what the interpreter and the imported modules already map
        limit = (_address_space_mib() + memory_mb) * _MIB
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        cpu = int(time.process_time()) + cpu_s
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # no core dump of customer data
        send.send_bytes(pickle.dumps(func(*args), protocol=pickle.HIGHEST_PROTOCOL))
    except BaseException:
        os._exit(1)


def _reap(proc, graceful: bool) -> None:
    if graceful:
        proc.join(KILL_GRACE_S)
    if proc.is_alive():
        proc.terminate()
        proc.join(KILL_GRACE_S)
    if proc.is_alive():
        proc.kill()
    proc.join()


def run_isolated(func: Callable, args: tuple, *, timeout_s: float, memory_mb: int) -> object:
    """Run the module-level `func(*args)` in a spawned child and return its (plain-data)
    result. `memory_mb` is the address space the task may add; the CPU limit is
    ceil(timeout_s) + 1 seconds. At the deadline the child is terminated, and killed after
    a 2 s grace period. The parent always joins the child."""
    ctx = multiprocessing.get_context("spawn")
    receive, send = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_child, args=(send, func, tuple(args), int(memory_mb),
                                            math.ceil(timeout_s) + 1), daemon=True)
    done = threading.Event()
    expired = threading.Event()

    def watchdog() -> None:
        if done.wait(timeout_s):
            return
        expired.set()
        try:
            proc.terminate()
            if not done.wait(KILL_GRACE_S):
                proc.kill()
        except (OSError, ValueError):
            pass  # already gone or closed

    timer = threading.Thread(target=watchdog, daemon=True)
    ok = started = False
    try:
        try:
            proc.start()
            started = True
        except OSError:
            raise IsolationFailed(FAILED) from None
        finally:
            send.close()  # the parent's copy: without this the pipe never reports EOF
        timer.start()
        try:
            data = receive.recv_bytes(MAX_RESULT_BYTES)
        except (EOFError, OSError):
            if expired.is_set():
                raise IsolationTimeout(TIMED_OUT) from None
            raise IsolationFailed(FAILED) from None
        done.set()
        if expired.is_set():
            raise IsolationTimeout(TIMED_OUT)
        try:
            result = _PlainUnpickler(io.BytesIO(data)).load()
        except Exception:
            raise IsolationFailed(FAILED) from None
        ok = True
        return result
    finally:
        done.set()
        if timer.is_alive():
            timer.join()
        receive.close()
        if started:
            _reap(proc, graceful=ok)
        proc.close()
