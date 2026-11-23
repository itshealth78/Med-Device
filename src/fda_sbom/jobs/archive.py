import gzip
import os
import re
import shutil
import stat
import tarfile
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath

from fda_sbom.jobs.errors import UnsafeArchive

# Archives are hostile input. Every violation raises UnsafeArchive with one of these
# constant messages (never a member name or path) after removing everything extracted.
BAD_NAME = "archive member name rejected"
BAD_TYPE = "archive member type not allowed"
LIMIT = "archive limit exceeded"
ENCRYPTED = "archive encrypted"
UNREADABLE = "archive unreadable or unsupported"
BAD_DEST = "archive destination rejected"

MAX_SEGMENT = 255
MAX_NAME = 1024
CHUNK = 64 * 1024
_DRIVE = re.compile(r"[A-Za-z]:")
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")


# Tar header kinds whose payload tarfile reads fully into memory (PAX, GNU long name/link).
_HEADER_KINDS = (b"x", b"g", b"X", b"L", b"K")
_NO_PAYLOAD = (b"1", b"2", b"3", b"4", b"5", b"6")  # tarfile skips no data for links, dirs, devices
MAX_EXT_HEADER = 64 * 1024


def _tar_size(field: bytes) -> int:
    if field[0] & 0x80:  # base-256 form
        return int.from_bytes(field, "big") & ((1 << (8 * len(field) - 1)) - 1)
    try:
        return int(field.strip(b"\0 ") or b"0", 8)
    except ValueError:
        return 0  # tarfile raises on this header itself


class _TarStream:
    """Read wrapper for a (decompressed) tar stream. It enforces a hard byte limit and,
    following the same header/payload boundaries tarfile does, refuses a PAX or GNU
    long-name header bigger than MAX_EXT_HEADER before tarfile buffers it in memory."""

    def __init__(self, source, limit: int):
        self._source = source
        self._left = limit
        self._skip = 0
        self._head = bytearray()

    def read(self, size: int = -1) -> bytes:
        data = self._source.read(size)
        self._left -= len(data)
        if self._left < 0:
            raise UnsafeArchive(LIMIT)
        view, pos = memoryview(data), 0
        while pos < len(view):
            if self._skip:
                step = min(self._skip, len(view) - pos)
                self._skip -= step
                pos += step
                continue
            take = min(512 - len(self._head), len(view) - pos)
            self._head += view[pos:pos + take]
            pos += take
            if len(self._head) == 512:
                self._skip = self._payload(bytes(self._head))
                self._head.clear()
        return data

    @staticmethod
    def _payload(header: bytes) -> int:
        kind = header[156:157]
        if kind == b"S":  # sparse members are rejected anyway; their extra headers would desync us
            raise UnsafeArchive(BAD_TYPE)
        if kind in _NO_PAYLOAD:
            return 0
        size = _tar_size(header[124:136])
        if kind in _HEADER_KINDS and size > MAX_EXT_HEADER:
            raise UnsafeArchive(LIMIT)
        return (size + 511) // 512 * 512


def _normalize(raw: str, is_dir: bool) -> PurePosixPath | None:
    """The member name as a safe relative path, or UnsafeArchive. "." and "./" (a root
    directory entry) give None. Backslash counts as a separator."""
    if not raw or any(unicodedata.category(ch) == "Cc" for ch in raw):
        raise UnsafeArchive(BAD_NAME)
    name = raw.replace("\\", "/")
    parts = name.split("/")
    if parts[-1] == "":
        parts.pop()  # trailing slash
    if name.startswith("/") or (parts and _DRIVE.match(parts[0])):
        raise UnsafeArchive(BAD_NAME)
    if any(p == "" or p == ".." for p in parts):
        raise UnsafeArchive(BAD_NAME)
    parts = [p for p in parts if p != "."]
    if any(len(p.encode("utf-8", "surrogatepass")) > MAX_SEGMENT for p in parts):
        raise UnsafeArchive(BAD_NAME)
    if len("/".join(parts)) > MAX_NAME:
        raise UnsafeArchive(BAD_NAME)
    if not parts:
        if is_dir:
            return None
        raise UnsafeArchive(BAD_NAME)
    return PurePosixPath(*parts)


class _Sink:
    """Writes validated members into a fresh directory and enforces the limits."""

    def __init__(self, root: Path, archive_size: int, max_files: int, max_total: int, max_ratio: int):
        self.root = root
        self.files: list[Path] = []
        self._seen: set[PurePosixPath] = set()
        self._entries = 0
        self._max_files = max_files
        self._max_total = max_total
        self._ratio_cap = max_ratio * archive_size
        self._total = 0

    def accept(self, raw: str, is_dir: bool) -> PurePosixPath | None:
        """Validate one member name (before anything is written for it)."""
        self._entries += 1  # every entry counts, including repeated "." root entries
        if self._entries > self._max_files:
            raise UnsafeArchive(LIMIT)
        rel = _normalize(raw, is_dir)
        if rel is None:
            return None
        if rel in self._seen:
            raise UnsafeArchive(BAD_NAME)
        self._seen.add(rel)
        return rel

    def declare(self, size: int) -> None:
        """Header-declared size of one member: reject before reading its data."""
        if size > self._max_total:
            raise UnsafeArchive(LIMIT)

    def _mkdirs(self, parts: tuple[str, ...]) -> Path:
        path = self.root
        for part in parts:
            path = path / part
            try:
                os.mkdir(path, 0o700)
                os.chmod(path, 0o700)
            except FileExistsError:
                if not stat.S_ISDIR(os.lstat(path).st_mode):  # a file or symlink is in the way
                    raise UnsafeArchive(BAD_NAME) from None
        return path

    def _inside(self, path: Path) -> None:
        if os.path.commonpath([self.root, os.path.realpath(path)]) != str(self.root):
            raise UnsafeArchive(BAD_NAME)

    def make_dir(self, rel: PurePosixPath) -> None:
        self._inside(self._mkdirs(rel.parts))

    def write_file(self, rel: PurePosixPath, reader) -> None:
        parent = self._mkdirs(rel.parts[:-1])
        target = parent / rel.parts[-1]
        self._inside(target)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as out:
            os.fchmod(out.fileno(), 0o600)
            written = 0
            while chunk := reader.read(CHUNK):
                written += len(chunk)
                self._total += len(chunk)
                # the real byte count decides, whatever the header declared
                if written > self._max_total or self._total > self._max_total or self._total > self._ratio_cap:
                    raise UnsafeArchive(LIMIT)
                out.write(chunk)
        self.files.append(Path(*rel.parts))


def _declared_total(infos) -> int:
    return sum(i.file_size for i in infos)


def _extract_zip(raw, sink: _Sink, archive_size: int, max_files: int, max_total: int, max_ratio: int) -> None:
    with zipfile.ZipFile(raw) as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise UnsafeArchive(LIMIT)
        plan = []
        for info in infos:
            if info.flag_bits & 0x1:
                raise UnsafeArchive(ENCRYPTED)
            if "\x00" in info.orig_filename:  # zipfile silently cuts names at NUL
                raise UnsafeArchive(BAD_NAME)
            kind = stat.S_IFMT(info.external_attr >> 16)
            if kind and kind not in (stat.S_IFREG, stat.S_IFDIR):
                raise UnsafeArchive(BAD_TYPE)
            is_dir = info.is_dir() or kind == stat.S_IFDIR
            plan.append((info, sink.accept(info.filename, is_dir), is_dir))
            sink.declare(info.file_size)
        declared = _declared_total(infos)
        if declared > max_total or declared > max_ratio * archive_size:
            raise UnsafeArchive(LIMIT)
        for info, rel, is_dir in plan:
            if is_dir:
                if rel is not None:
                    sink.make_dir(rel)
                continue
            with zf.open(info) as member:
                sink.write_file(rel, member)


def _extract_tar(raw, gzipped: bool, sink: _Sink, archive_size: int, max_files: int, max_total: int,
                 max_ratio: int) -> None:
    source = gzip.GzipFile(fileobj=raw, mode="rb") if gzipped else raw
    # file data (bounded by the size and ratio caps) plus headers and padding; anything
    # beyond is not a plausible archive
    stream = _TarStream(source, min(max_total, max_ratio * archive_size) + max_files * 1024 + 20 * 1024)
    try:
        with tarfile.open(fileobj=stream, mode="r|") as tf:
            declared = 0
            for member in tf:
                tf.members.clear()  # stream mode would otherwise keep every TarInfo
                if member.isdir():
                    rel = sink.accept(member.name, True)
                    if rel is not None:
                        sink.make_dir(rel)
                elif member.isreg() and not member.issparse():
                    rel = sink.accept(member.name, False)
                    declared += member.size
                    sink.declare(member.size)
                    if declared > max_total:
                        raise UnsafeArchive(LIMIT)
                    sink.write_file(rel, tf.extractfile(member))
                else:  # symlink, hard link, device, FIFO, sparse: rejected, not skipped
                    raise UnsafeArchive(BAD_TYPE)
    finally:
        if gzipped:
            source.close()


def _sniff(raw) -> str:
    head = raw.read(512)
    raw.seek(0)
    if head.startswith(_ZIP_MAGIC):
        return "zip"
    if head.startswith(b"\x1f\x8b"):
        return "tgz"
    if head[257:262] == b"ustar":
        return "tar"
    raise UnsafeArchive(UNREADABLE)


def _create_dest(dest_dir: Path) -> Path:
    parent = dest_dir.parent
    if parent.is_symlink() or not parent.is_dir() or dest_dir.is_symlink():
        raise UnsafeArchive(BAD_DEST)
    try:
        os.mkdir(dest_dir, 0o700)  # fails when it already exists: never extract into old content
        os.chmod(dest_dir, 0o700)
    except OSError:
        raise UnsafeArchive(BAD_DEST) from None
    return Path(os.path.realpath(dest_dir))


def extract_archive(archive_path: Path, dest_dir: Path, *, max_files: int = 20_000,
                    max_total_bytes: int = 500 * 1024 * 1024, max_ratio: int = 100) -> list[Path]:
    """Extract a .zip, .tar or .tar.gz (decided by magic bytes) into the new directory
    dest_dir and return the regular files, relative to it. Member names are validated
    before their data is written; links, devices and other special members are rejected;
    sizes are counted while streaming. Any violation removes dest_dir entirely and raises
    UnsafeArchive. Nested archives are ordinary files."""
    archive_path, dest_dir = Path(archive_path), Path(dest_dir)
    try:
        fd = os.open(archive_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise UnsafeArchive(UNREADABLE) from None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):  # a directory would make os.fdopen raise with the path
        os.close(fd)
        raise UnsafeArchive(UNREADABLE)
    with os.fdopen(fd, "rb") as raw:
        kind = _sniff(raw)
        sink = _Sink(_create_dest(dest_dir), info.st_size, max_files, max_total_bytes, max_ratio)
        try:
            if kind == "zip":
                _extract_zip(raw, sink, info.st_size, max_files, max_total_bytes, max_ratio)
            else:
                _extract_tar(raw, kind == "tgz", sink, info.st_size, max_files, max_total_bytes, max_ratio)
        except BaseException as e:
            shutil.rmtree(sink.root, ignore_errors=True)
            if isinstance(e, UnsafeArchive) or not isinstance(e, Exception):
                raise
            raise UnsafeArchive(UNREADABLE) from None  # corrupt, truncated, or an OS error
    return sink.files
