"""Background analysis runs: a bounded in-process worker pool, no queue.

A run is accepted only when a worker slot is free and the job has no run of its own in flight here;
otherwise the caller gets a constant refusal at once. The store's begin_run lock stays the authority
(it also covers a crashed run, by TTL); the in-process set only makes the refusal immediate and keeps
a losing request from taking a slot. Logs carry the job id and the exception class name only."""
import functools
import logging
import threading
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from ..enrich.clients import CisaKevClient, EndOfLifeClient, OsvClient
from ..inputs.errors import LlmUnavailable, MissingApiKey
from ..inputs.llm_clients import make_client
from ..inputs.syft_adapter import SubprocessRunner
from ..jobs import JobBusy, JobLocked, JobNotFound
from ..jobs.pipeline import Dependencies, run_pipeline

log = logging.getLogger("fda_sbom.web")

MAX_FAILED_MEMORY = 1000  # jobs whose last run failed, remembered in memory (oldest forgotten first)
ACCEPTED, FULL, DUPLICATE = "accepted", "full", "duplicate"


def production_deps(config) -> Dependencies:
    """Real OSV/KEV/endoflife clients. The LLM client exists only when the operator opted in
    (FDA_SBOM_LLM_EXTRACTION=1) AND the selected provider's API key is set: otherwise `document` uploads fail
    with a gap, as the pipeline defines, and nothing a customer uploads is sent to an LLM provider."""
    llm = None
    if config.llm_extraction:
        try:
            llm = make_client(config.llm_provider)
        except (MissingApiKey, LlmUnavailable, ValueError):
            llm = None
    return Dependencies(vuln=OsvClient(), kev=CisaKevClient(), support=EndOfLifeClient(), llm=llm,
                        runner=SubprocessRunner(), today=datetime.now(timezone.utc).date(),
                        now=lambda: datetime.now(timezone.utc))


def production_factory(config) -> Callable[[], Dependencies]:
    return functools.partial(production_deps, config)


class RunPool:
    def __init__(self, store, deps_factory: Callable[[], Dependencies], workers: int):
        self._store, self._factory = store, deps_factory
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="fda-run")
        self._free = workers
        self._active: set[str] = set()
        self._failed: OrderedDict[str, None] = OrderedDict()
        self._lock = threading.Lock()
        self._closed = False

    def submit(self, job_id: str, owner_id: str) -> str:
        """ACCEPTED, DUPLICATE (this job already has a run in flight here) or FULL (every worker busy)."""
        with self._lock:
            if self._closed or self._free <= 0:
                return FULL
            if job_id in self._active:
                return DUPLICATE
            self._free -= 1
            self._active.add(job_id)
            self._failed.pop(job_id, None)
        try:
            self._executor.submit(self._work, job_id, owner_id)
        except RuntimeError:  # the executor was shut down between the check and the submit
            self._release(job_id)
            return FULL
        return ACCEPTED

    def active(self, job_id: str) -> bool:
        """A run of this job was accepted here and has not finished (it may not hold the store lock yet)."""
        with self._lock:
            return job_id in self._active

    def failed(self, job_id: str) -> bool:
        """The last run of this job ended in an unexpected error (kept in memory only)."""
        with self._lock:
            return job_id in self._failed

    def _release(self, job_id: str) -> None:
        with self._lock:
            self._free += 1
            self._active.discard(job_id)

    def _work(self, job_id: str, owner_id: str) -> None:
        try:
            run_pipeline(self._store, job_id, owner_id, self._factory())
        except (JobBusy, JobLocked, JobNotFound) as exc:  # another run holds the job, or it was finalized or deleted
            log.info("run ended job=%s type=%s", job_id, type(exc).__name__)
        except Exception as exc:  # the store releases the run flag itself (run_pipeline's finally)
            log.error("run failed job=%s type=%s", job_id, type(exc).__name__)
            with self._lock:
                self._failed[job_id] = None
                while len(self._failed) > MAX_FAILED_MEMORY:
                    self._failed.popitem(last=False)
        finally:
            self._release(job_id)

    def shutdown(self) -> None:
        with self._lock:
            self._closed = True
        self._executor.shutdown(wait=False, cancel_futures=True)
