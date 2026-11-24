class JobError(Exception):
    """Base for job-store failures. Messages are constant text: never a file name,
    archive member name, owner id or path (all customer-controlled)."""


class JobNotFound(JobError):
    """No such job for this owner. Unknown, malformed and foreign job ids all raise
    this with the same message, so the store is no existence oracle."""


class UploadRejected(JobError):
    """The upload was refused (empty, too large, over a per-job cap, bad file name)."""


class UnsafeArchive(JobError):
    """The archive is unsupported, corrupt, or violates an extraction safety rule."""


class JobLocked(JobError):
    """The job is finalized and no longer accepts changes."""


class JobBusy(JobError):
    """A pipeline run is already in progress for this job."""


class JobTooLarge(JobError):
    """The run would produce more components than a job may hold."""


class ResultTooLarge(JobError):
    """A stored result blob exceeds the size cap."""


class ResultUnreadable(JobError):
    """A stored result blob is missing its safety properties (symlink, not a regular file,
    oversize) or its content is corrupt."""


class PipelineFailed(JobError):
    """A pipeline stage failed unexpectedly. The message is constant; `stage` is a constant
    code. The cause is never chained: it may carry customer text."""

    def __init__(self, stage: str):
        super().__init__("pipeline failed")
        self.stage = stage


class JobLimitReached(JobError):
    """The owner already has the maximum number of jobs."""


class StorageLimitReached(JobError):
    """The upload would take the owner past their total upload bytes."""
