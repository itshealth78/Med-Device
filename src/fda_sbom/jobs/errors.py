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
