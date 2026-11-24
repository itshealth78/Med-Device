import ctypes
import importlib
import io
import math
import os
import pickle
import resource
import select
import signal
import struct
import subprocess
import sys
import time
from collections.abc import Callable

# Untrusted documents (PDF, XLSX, CSV) are parsed by libraries that can hang, exhaust memory
# or crash. They run in a child interpreter started fresh (never forked: no inherited state,
# locks or descriptors, and no re-import of the application's __main__, so applications need
# no `if __name__ == "__main__"` guard for it) with a minimal environment (no API keys), in
# its own session and process group, under resource limits. The parent enforces the deadline
# itself (a deadline on the result pipe, not on EOF), then kills the whole group, so a
# grandchild holding the pipe cannot extend it. Messages are constant text: the child's
# traceback and exception text may carry customer content and are never forwarded.

TIMED_OUT = "isolated task timed out"
FAILED = "isolated task failed"
MAX_RESULT_BYTES = 32 * 1024 * 1024
KILL_GRACE_S = 2.0
_MIB = 1024 * 1024
_HEADER = struct.Struct(">Q")
_PR_SET_PDEATHSIG = 1
_PR_SET_DUMPABLE = 4
_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "PYTHONHASHSEED")
_BOOT = ("import sys,pickle;b=pickle.load(sys.stdin.buffer);sys.path[:0]=b['path'];"
         "import fda_sbom.jobs.isolation as i;i._child_main(b)")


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


def _harden_child(parent_pid: int) -> None:
    """No core dump (a piped core handler such as apport would write the child's memory, customer
    text included, to disk: RLIMIT_CORE of 1 makes the kernel refuse a piped core and
    non-dumpable stops any dump), and die with the parent."""
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError
    if libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0) != 0:
        raise OSError
    if os.getppid() != parent_pid:  # the parent died before the signal was armed
        raise OSError


def _child_main(spec: dict) -> None:
    """Runs in the child after its bootstrap. Any failure is a silent non-zero exit."""
    try:
        _harden_child(spec["ppid"])
        func = getattr(importlib.import_module(spec["module"]), spec["name"])
        # the budget is on top of what the interpreter and the imported modules already map
        limit = (_address_space_mib() + spec["memory_mb"]) * _MIB
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        cpu = int(time.process_time()) + spec["cpu_s"]
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        data = pickle.dumps(func(*spec["args"]), protocol=pickle.HIGHEST_PROTOCOL)
        with os.fdopen(spec["fd"], "wb") as out:
            out.write(_HEADER.pack(len(data)))
            out.write(data)
    except BaseException:
        os._exit(1)
    os._exit(0)


def _environment() -> dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_KEYS if k in os.environ}
    env.setdefault("PATH", "/usr/bin:/bin")
    env.setdefault("PYTHONHASHSEED", "0")
    return env


def _signal_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _read_exact(fd: int, count: int, deadline: float) -> bytes:
    poller = select.poll()  # not select(): that fails for descriptors numbered 1024 and up
    poller.register(fd, select.POLLIN)
    chunks: list[bytes] = []
    while count:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not poller.poll(math.ceil(remaining * 1000)):
            raise IsolationTimeout(TIMED_OUT)
        chunk = os.read(fd, min(count, _MIB))
        if not chunk:  # the child ended without a complete answer
            raise IsolationFailed(FAILED)
        chunks.append(chunk)
        count -= len(chunk)
    return b"".join(chunks)


def run_isolated(func: Callable, args: tuple, *, timeout_s: float, memory_mb: int) -> object:
    """Run the module-level `func(*args)` in a child interpreter and return its (plain-data)
    result. `memory_mb` is the address space the task may add; the CPU limit is
    ceil(timeout_s) + 1 seconds. At the deadline the child's process group is terminated and
    killed after a 2 s grace period; the group is always killed and the child always reaped."""
    name = getattr(func, "__qualname__", "")
    module = getattr(func, "__module__", "")
    if not name or "." in name or "<" in name or module == "__main__":
        raise IsolationFailed(FAILED)
    deadline = time.monotonic() + timeout_s
    read_fd, write_fd = os.pipe()
    proc = None
    timed_out = False
    try:
        try:
            spec = {"path": [p for p in sys.path if p], "module": module, "name": name, "args": tuple(args),
                    "fd": write_fd, "ppid": os.getpid(), "memory_mb": int(memory_mb), "cpu_s": math.ceil(timeout_s) + 1}
            proc = subprocess.Popen(
                [sys.executable, "-P", "-c", _BOOT], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env=_environment(), cwd="/", pass_fds=(write_fd,),
                start_new_session=True)
        except (OSError, ValueError, pickle.PicklingError):
            raise IsolationFailed(FAILED) from None
        finally:
            os.close(write_fd)  # the parent's copy: only the child (and its descendants) hold it now
        try:
            proc.stdin.write(pickle.dumps(spec))
            proc.stdin.close()
        except (OSError, pickle.PicklingError):
            raise IsolationFailed(FAILED) from None
        try:
            (size,) = _HEADER.unpack(_read_exact(read_fd, _HEADER.size, deadline))
            if size > MAX_RESULT_BYTES:
                raise IsolationFailed(FAILED)
            data = _read_exact(read_fd, size, deadline)
        except IsolationTimeout:
            timed_out = True
            _signal_group(proc.pid, signal.SIGTERM)
            raise
        try:
            return _PlainUnpickler(io.BytesIO(data)).load()
        except Exception:
            raise IsolationFailed(FAILED) from None
    finally:
        os.close(read_fd)
        if proc is not None:
            if timed_out:  # a grace period for SIGTERM, then the group is killed below
                try:
                    proc.wait(KILL_GRACE_S)
                except subprocess.TimeoutExpired:
                    pass
            _signal_group(proc.pid, signal.SIGKILL)  # the leader and any grandchild still in the group
            proc.wait()
            if not proc.stdin.closed:
                proc.stdin.close()
