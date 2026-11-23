import gzip
import os
import re
import shutil
import stat
import struct
import tarfile
import unicodedata
import zipfile
from pathlib import Path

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
_HEADER_KINDS = (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE,
                 tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK)
# Headers that rename or retarget the NEXT member. tarfile and GNU tar disagree about which of
# several wins, so at most ONE of them (counting x, X, L and K together) may precede a member.
_PER_MEMBER_KINDS = (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE, tarfile.GNUTYPE_LONGNAME,
                     tarfile.GNUTYPE_LONGLINK)
MAX_DIRS = 20_000
MAX_DOT_ENTRIES = 1000  # "." / "./" root entries: harmless once, a CPU sink in millions
MAX_EXT_HEADER = 64 * 1024  # one PAX / GNU long-name header
MAX_HEADER_BYTES = 1024 * 1024  # all of them together, plus HEADER_ALLOWANCE per entry
HEADER_ALLOWANCE = 1024  # a legitimate entry's own extended header (GNU tar --format=posix) fits
MAX_HEADER_CEILING = 8 * 1024 * 1024  # hard ceiling whatever max_header_bytes says
MAX_GLOBAL_HEADERS = 1024  # all global PAX ("g") payloads together: every later member pays for them
ENTRY_OVERHEAD = 2048  # stream bytes per entry beyond its data: headers and padding


class _HeaderBudget:
    """Running total of extended-header bytes in one extraction."""

    def __init__(self, cap: int):
        self.cap = cap
        self.used = 0
        self.global_used = 0
        self.per_member = 0  # x/X/L/K headers seen since the last real member
        self.entries = lambda: 0  # replaced by the sink's entry counter


class _Replay:
    """Hands tarfile an extended-header payload that was already read, then the real stream."""

    def __init__(self, buffered: bytes, real):
        self._buffered = buffered
        self._real = real

    def read(self, size: int = -1) -> bytes:
        if self._buffered:
            if size is None or size < 0:  # "everything": the whole buffer, not buffered[:-1]
                data, self._buffered = self._buffered, b""
            else:
                data, self._buffered = self._buffered[:size], self._buffered[size:]
            return data
        return self._real.read(size)

    def __getattr__(self, name):
        return getattr(self._real, name)


def _scan_pax(payload: bytes, size: int, is_global: bool) -> None:
    """Strict, independent parse of "<len> <key>=<value>\n" records (the payload is already
    bounded by MAX_EXT_HEADER). Refuses records that change the size tarfile uses for the data
    (size, GNU.sparse.*, which would silently truncate what is written) and, in a global
    header, path/linkpath (a global rename would apply to every member). Anything malformed
    is unreadable. Independent of how tarfile merges headers into pax_headers."""
    # tarfile parses the whole block-padded payload and applies records placed after the
    # declared size (up to the first NUL); GNU tar does not: they must not exist at all.
    if payload[size:].strip(b"\0"):
        raise UnsafeArchive(UNREADABLE)
    pos = 0
    while pos < size:
        space = payload.find(b" ", pos, min(pos + 8, size))
        digits = payload[pos:space] if space > 0 else b""
        if not digits.isdigit():
            raise UnsafeArchive(UNREADABLE)
        end = pos + int(digits)
        if end > size or end <= space + 1 or payload[end - 1:end] != b"\n":
            raise UnsafeArchive(UNREADABLE)
        key, equals, _ = payload[space + 1:end - 1].partition(b"=")
        if not equals or not key:
            raise UnsafeArchive(UNREADABLE)
        # GNU tar applies a key with leading whitespace, tarfile does not: refuse the ambiguity
        if key[:1] in (b" ", b"\t") or b"\0" in key:
            raise UnsafeArchive(UNREADABLE)
        if key == b"size" or key.startswith(b"GNU.sparse."):
            raise UnsafeArchive(BAD_TYPE)
        if is_global and key in (b"path", b"linkpath"):
            raise UnsafeArchive(BAD_TYPE)
        pos = end


def _checked_tarinfo(budget: _HeaderBudget) -> type[tarfile.TarInfo]:
    """A TarInfo class that judges every header by tarfile's own parse (self.type and
    self.size), so there is no second parser that could disagree with tarfile's framing.
    Oversized extended headers are refused before tarfile reads them into memory, and a
    header tarfile cannot interpret is an error, never a silent end of archive."""

    class CheckedTarInfo(tarfile.TarInfo):
        @classmethod
        def fromtarfile(cls, tf):
            try:
                return super().fromtarfile(tf)
            except tarfile.EOFHeaderError:
                # One zero block is not an end marker by itself: only an empty or all-NUL
                # block after it makes this the real end of the archive.
                rest = tf.fileobj.read(tarfile.BLOCKSIZE)
                if rest.count(b"\0") != len(rest):
                    raise UnsafeArchive(UNREADABLE) from None
                raise
            except (tarfile.InvalidHeaderError, tarfile.TruncatedHeaderError, tarfile.EmptyHeaderError):
                # tarfile would treat these after the first member as "end of archive"
                raise UnsafeArchive(UNREADABLE) from None

        def _sparse(self, *args, **kwargs):
            # PAX sparse maps are read (and grown in memory) before the member is returned
            raise UnsafeArchive(BAD_TYPE)

        _proc_gnusparse_00 = _proc_gnusparse_01 = _proc_gnusparse_10 = _sparse

        def _proc_member(self, tf):
            if self.type == tarfile.GNUTYPE_SPARSE:
                raise UnsafeArchive(BAD_TYPE)
            if self.type in _PER_MEMBER_KINDS:
                budget.per_member += 1
                if budget.per_member > 1:
                    raise UnsafeArchive(BAD_TYPE)
            elif self.type == tarfile.XGLTYPE:
                if budget.per_member:  # a global header between a per-member header and its member
                    raise UnsafeArchive(BAD_TYPE)
            else:
                budget.per_member = 0  # a real member: the next one starts clean
            if self.type in _HEADER_KINDS:
                budget.used += self.size
                allowed = min(budget.cap + HEADER_ALLOWANCE * budget.entries(), MAX_HEADER_CEILING)
                if self.size > MAX_EXT_HEADER or budget.used > allowed:
                    raise UnsafeArchive(LIMIT)
                if self.type == tarfile.XGLTYPE:
                    budget.global_used += self.size
                    if budget.global_used > MAX_GLOBAL_HEADERS:
                        raise UnsafeArchive(LIMIT)
                if self.type in (tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE):
                    payload = tf.fileobj.read(self._block(self.size))
                    _scan_pax(payload, self.size, self.type == tarfile.XGLTYPE)
                    real = tf.fileobj
                    tf.fileobj = _Replay(payload, real)
                    try:
                        return super()._proc_member(tf)
                    finally:
                        tf.fileobj = real
            return super()._proc_member(tf)

    return CheckedTarInfo


class _TarStream:
    """Read wrapper for a (decompressed) tar stream with a hard byte limit. The limit
    follows the compressed bytes consumed so far, so padding after the gzip stream
    cannot raise it."""

    def __init__(self, source, raw, max_total: int, max_ratio: int, max_files: int):
        self._source = source
        self._raw = raw
        self._seen = 0
        self._max_total = max_total
        self._max_ratio = max_ratio
        self._slack = max_files * ENTRY_OVERHEAD + 20 * 1024

    def read(self, size: int = -1) -> bytes:
        data = self._source.read(size)
        self._seen += len(data)
        if self._seen > min(self._max_total, self._max_ratio * self._raw.tell()) + self._slack:
            raise UnsafeArchive(LIMIT)
        return data


def _normalize(raw: str, is_dir: bool) -> tuple[str, ...] | None:
    """The member name as a safe relative path, or UnsafeArchive. "." and "./" (a root
    directory entry) give None. Backslash counts as a separator."""
    # Cc: control characters. Cs: lone surrogates, i.e. names that are not valid UTF-8
    if not raw or any(unicodedata.category(ch) in ("Cc", "Cs") for ch in raw):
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
    return tuple(parts)


class _Sink:
    """Writes validated members into a fresh directory and enforces the limits: regular files
    (max_files), unique directories, explicit or implicit, root excluded (max_dirs), "."
    entries (MAX_DOT_ENTRIES), and an overall entry bound as a CPU guard."""

    def __init__(self, root: Path, consumed, max_files: int, max_dirs: int, max_total: int, max_ratio: int):
        self.root = root
        self._root_s = str(root)
        self._dirs: set[tuple[str, ...]] = {()}  # directories created so far (the root is not counted)
        self.files: list[Path] = []
        self._seen: set[tuple[str, ...]] = set()
        self._entries = 0
        self._files = 0
        self._dots = 0
        self._max_files = max_files
        self._max_dirs = max_dirs
        self._max_entries = 2 * max_files + max_dirs
        self._max_total = max_total
        self._max_ratio = max_ratio
        self._consumed = consumed  # compressed bytes read so far
        self._total = 0

    def accept(self, raw: str, is_dir: bool) -> tuple[str, ...] | None:
        """Validate one member name (before anything is written for it)."""
        self._entries += 1
        if self._entries > self._max_entries:
            raise UnsafeArchive(LIMIT)
        rel = _normalize(raw, is_dir)
        if rel is None:
            self._dots += 1
            if self._dots > MAX_DOT_ENTRIES:
                raise UnsafeArchive(LIMIT)
            return None
        if rel in self._seen:
            raise UnsafeArchive(BAD_NAME)
        if not is_dir:
            self._files += 1
            if self._files > self._max_files:
                raise UnsafeArchive(LIMIT)
        self._seen.add(rel)
        return rel

    @property
    def entries(self) -> int:
        return self._entries

    def declare(self, size: int) -> None:
        """Header-declared size of one member: reject before reading its data."""
        if size > self._max_total:
            raise UnsafeArchive(LIMIT)

    def _mkdir(self, parts: tuple[str, ...]) -> None:
        if len(self._dirs) > self._max_dirs:  # unique directories, explicit and implicit (root excluded)
            raise UnsafeArchive(LIMIT)
        path = self._root_s + os.sep + os.sep.join(parts)
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:  # everything here is ours: an existing entry is a name clash
            raise UnsafeArchive(BAD_NAME) from None
        os.chmod(path, 0o700)
        self._dirs.add(parts)

    def _ensure_dir(self, parts: tuple[str, ...]) -> None:
        """Create the directory and any missing parents, each exactly once: the nearest
        known ancestor is found first, so a path is walked once, not once per member."""
        missing = []
        depth = len(parts)
        while depth and parts[:depth] not in self._dirs:
            missing.append(depth)
            depth -= 1
        for depth in reversed(missing):
            self._mkdir(parts[:depth])

    def make_dir(self, rel: tuple[str, ...]) -> None:
        self._ensure_dir(rel)

    def write_file(self, rel: tuple[str, ...], reader) -> None:
        # Containment is guaranteed by construction, with no per-member realpath:
        #  1. the root is a fresh directory this call created (symlinked parent refused);
        #  2. every directory below it is made here by os.mkdir, which never follows a
        #     symlink and fails on an existing entry;
        #  3. no symlink (or any non-regular file) is ever created, and member names carry no
        #     "..", absolute, drive or empty segment (see _normalize);
        #  4. the file is opened O_CREAT|O_EXCL|O_NOFOLLOW.
        self._ensure_dir(rel[:-1])
        target = self._root_s + os.sep + os.sep.join(rel)
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        except FileExistsError:  # e.g. the path is already an implicitly created directory
            raise UnsafeArchive(BAD_NAME) from None
        with os.fdopen(fd, "wb") as out:
            self._verify_open_file(fd)
            os.fchmod(fd, 0o600)
            written = 0
            while chunk := reader.read(CHUNK):
                written += len(chunk)
                self._total += len(chunk)
                # the real byte count decides, whatever the header declared
                if written > self._max_total or self._total > self._max_total or self._total > self._max_ratio * self._consumed():
                    raise UnsafeArchive(LIMIT)
                out.write(chunk)
        self.files.append(Path(*rel))

    def _verify_open_file(self, fd: int) -> None:
        """Detection only, after the fact (the file already exists when this fires, and the
        caller's cleanup removes the destination, not a path outside it): one readlink of
        where the kernel says the open file is. Containment rests on the four guarantees in
        write_file, not on this check."""
        try:
            real = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            return  # no /proc: the guarantees above still hold
        if not real.startswith(self._root_s + os.sep):
            raise UnsafeArchive(BAD_NAME)


def _declared_total(infos) -> int:
    return sum(i.file_size for i in infos)


CD_ENTRY = 46  # fixed part of a central directory entry
MAX_CD_BYTES = 16 * 1024 * 1024


def _check_central_directory(raw, archive_size: int, limit: int) -> int:
    """Walk the central directory BEFORE zipfile builds its entry list, bounded in bytes and
    entries, using zipfile's own end-record selection (same EOCD / zip64 record, same
    prepended-data arithmetic) so both see the same directory. zipfile ignores the declared
    entry count and walks by byte size, so this walks by byte size too, and a directory
    whose real count disagrees with the declared one is refused."""
    rec = zipfile._EndRecData(raw)
    if not rec:
        raise UnsafeArchive(UNREADABLE)
    size_cd, declared = rec[zipfile._ECD_SIZE], rec[zipfile._ECD_ENTRIES_TOTAL]
    if size_cd > min(MAX_CD_BYTES, limit * (CD_ENTRY + 1024 + 2 * 65535)):
        raise UnsafeArchive(LIMIT)
    start = rec[zipfile._ECD_LOCATION] - size_cd  # offset + prepended data, as zipfile computes it
    if start < 0 or start + size_cd > archive_size:
        raise UnsafeArchive(UNREADABLE)
    raw.seek(start)
    data = raw.read(size_cd)
    raw.seek(0)
    pos = count = 0
    while pos < size_cd:
        if pos + CD_ENTRY > size_cd or data[pos:pos + 4] != zipfile.stringCentralDir:
            raise UnsafeArchive(UNREADABLE)
        name, extra, comment = struct.unpack_from("<HHH", data, pos + 28)
        pos += CD_ENTRY + name + extra + comment
        count += 1
        if count > limit:
            raise UnsafeArchive(LIMIT)
    if pos != size_cd or count != declared:
        raise UnsafeArchive(UNREADABLE)
    return count


def _extract_zip(raw, sink: _Sink, archive_size: int, max_files: int, max_dirs: int, max_total: int,
                 max_ratio: int) -> None:
    walked = _check_central_directory(raw, archive_size, 2 * max_files + max_dirs)  # before ZipFile builds its list
    with zipfile.ZipFile(raw) as zf:
        infos = zf.infolist()
        if len(infos) != walked:  # zipfile and our walk must see the same directory
            raise UnsafeArchive(UNREADABLE)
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
            # unzip writes a directory-attributed entry without a trailing slash as a FILE;
            # a directory carrying data would be dropped: refuse both, never reinterpret
            if is_dir and (not info.filename.endswith("/") or info.file_size > 0):
                raise UnsafeArchive(BAD_TYPE)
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


def _refuse_size_overrides(tf: tarfile.TarFile, member: tarfile.TarInfo) -> None:
    """PAX "size" and GNU sparse records replace the size tarfile uses for the data, so
    a file would be written truncated (GNU tar errors out on these). Refused whether they
    arrive in an extended or a global header."""
    for headers in (tf.pax_headers, member.pax_headers):
        if "size" in headers or any(key.startswith("GNU.sparse.") for key in headers):
            raise UnsafeArchive(BAD_TYPE)
    if "path" in tf.pax_headers or "linkpath" in tf.pax_headers:  # only a global header can put them here
        raise UnsafeArchive(BAD_TYPE)


def _extract_tar(raw, gzipped: bool, sink: _Sink, max_files: int, max_dirs: int, max_total: int,
                 max_ratio: int, max_header_bytes: int) -> None:
    source = gzip.GzipFile(fileobj=raw, mode="rb") if gzipped else raw
    stream = _TarStream(source, raw, max_total, max_ratio, max_files)
    budget = _HeaderBudget(max_header_bytes)
    budget.entries = lambda: sink.entries
    try:
        with tarfile.open(fileobj=stream, mode="r|", tarinfo=_checked_tarinfo(budget)) as tf:
            declared = 0
            for member in tf:
                tf.members.clear()  # stream mode would otherwise keep every TarInfo
                _refuse_size_overrides(tf, member)
                if member.isdir():
                    rel = sink.accept(member.name, True)
                    if rel is not None:
                        sink.make_dir(rel)
                elif member.isreg() and not member.issparse():
                    # GNU tar makes a directory and skips the data; tarfile strips a PAX path's trailing "/"
                    if member.name.endswith("/") or member.pax_headers.get("path", "").endswith("/"):
                        raise UnsafeArchive(BAD_TYPE)
                    rel = sink.accept(member.name, False)
                    declared += member.size
                    sink.declare(member.size)
                    if declared > max_total:
                        raise UnsafeArchive(LIMIT)
                    sink.write_file(rel, tf.extractfile(member))
                else:  # symlink, hard link, device, FIFO, sparse: rejected, not skipped
                    raise UnsafeArchive(BAD_TYPE)
            # Nothing but NUL padding may follow the end of the archive: a second archive
            # appended to the first would otherwise be dropped without a word.
            while data := tf.fileobj.read(CHUNK):
                if data.count(b"\0") != len(data):
                    raise UnsafeArchive(UNREADABLE)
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


def _cleanup(root: Path) -> None:
    """Remove the partial destination. Never raises: a failing cleanup (even a MemoryError)
    must not replace the UnsafeArchive the caller is about to get."""
    for _ in range(2):
        try:
            shutil.rmtree(root, ignore_errors=True)
            return
        except Exception:
            continue


def extract_archive(archive_path: Path, dest_dir: Path, *, max_files: int = 20_000, max_dirs: int = MAX_DIRS,
                    max_total_bytes: int = 500 * 1024 * 1024, max_ratio: int = 100,
                    max_header_bytes: int = MAX_HEADER_BYTES) -> list[Path]:
    """Extract a .zip, .tar or .tar.gz (decided by magic bytes) into the new directory
    dest_dir and return the regular files, relative to it. Member names are validated
    before their data is written; links, devices and other special members are rejected;
    sizes are counted while streaming. max_files caps regular files, max_dirs unique directories. max_header_bytes caps the total of PAX/GNU long-name
    header payloads (plus 1 KiB per entry). Any violation removes dest_dir entirely and raises
    UnsafeArchive. Nested archives are ordinary files."""
    archive_path, dest_dir = Path(archive_path), Path(dest_dir)
    try:
        # O_NONBLOCK: opening a FIFO must not hang before the type check below
        fd = os.open(archive_path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        raise UnsafeArchive(UNREADABLE) from None
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):  # a directory would make os.fdopen raise with the path
        os.close(fd)
        raise UnsafeArchive(UNREADABLE)
    os.set_blocking(fd, True)
    with os.fdopen(fd, "rb") as raw:
        kind = _sniff(raw)
        consumed = (lambda: info.st_size) if kind == "zip" else raw.tell
        sink = _Sink(_create_dest(dest_dir), consumed, max_files, max_dirs, max_total_bytes, max_ratio)
        try:
            if kind == "zip":
                _extract_zip(raw, sink, info.st_size, max_files, max_dirs, max_total_bytes, max_ratio)
            else:
                _extract_tar(raw, kind == "tgz", sink, max_files, max_dirs, max_total_bytes, max_ratio, max_header_bytes)
        except BaseException as e:
            _cleanup(sink.root)
            if isinstance(e, UnsafeArchive) or not isinstance(e, Exception):
                raise
            raise UnsafeArchive(UNREADABLE) from None  # corrupt, truncated, or an OS error
    return sink.files
