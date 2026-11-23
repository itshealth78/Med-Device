class UnsupportedFormat(Exception):
    """The input file is not a format this tool can read."""


class ScannerUnavailable(Exception):
    """The scanner could not produce a usable result (missing, timed out,
    failed, or unusable output). The caller records a gap, not a crash."""
