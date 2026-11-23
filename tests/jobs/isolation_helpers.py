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
