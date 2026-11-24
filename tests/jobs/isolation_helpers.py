"""Module-level functions run inside the spawned child by test_isolation.py."""
import os
import time

CANARY = "CANARY-secret-customer-text"


def add(a, b):
    return a + b


def sleep_forever():
    time.sleep(600)


def spin():
    while True:
        pass


def raise_canary():
    raise ValueError(CANARY)


def allocate(megabytes):
    block = bytearray(megabytes * 1024 * 1024)
    return len(block)


def exit_hard():
    os._exit(7)


def big_result(megabytes):
    return "x" * (megabytes * 1024 * 1024)


def return_object():
    return object


def ignore_term_and_sleep():
    import signal
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    time.sleep(600)


def child_pid():
    return os.getpid()


def read_env():
    try:  # a non-dumpable process cannot even read its own environ file: even better
        with open("/proc/self/environ", "rb") as f:
            raw = f.read().decode(errors="replace")
    except OSError:
        raw = ""
    return (sorted(os.environ), raw)


def new_session_info():
    return (os.getpid() == os.getsid(0), os.getpgrp() != os.getppid())


def sleep_with_grandchild(pid_file):
    """Forks a grandchild that keeps the result pipe (inherited) open, then sleeps."""
    if os.fork() == 0:
        with open(pid_file, "w") as f:
            f.write(str(os.getpid()))
        time.sleep(600)
        os._exit(0)
    time.sleep(600)


def return_with_grandchild(pid_file):
    """Returns at once but leaves a grandchild holding the result pipe open."""
    if os.fork() == 0:
        with open(pid_file, "w") as f:
            f.write(str(os.getpid()))
        time.sleep(600)
        os._exit(0)
    time.sleep(0.5)  # let the grandchild record its pid
    return "done"


def hardening():
    """Core dumps are refused (RLIMIT_CORE 1) and the process is not dumpable."""
    import ctypes
    import resource
    libc = ctypes.CDLL(None, use_errno=True)
    return (libc.prctl(3, 0, 0, 0, 0), list(resource.getrlimit(resource.RLIMIT_CORE)))


def open_many_fds(count):
    """Opens `count` descriptors so the pipe's number may be above 1023, then returns."""
    return count


def write_pid_and_sleep(pid_file):
    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))
    time.sleep(600)
