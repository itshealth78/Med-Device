import gzip
import io
import os
import shutil
import stat
import tarfile
import warnings
import zipfile
from pathlib import Path

import pytest

from fda_sbom.jobs import archive as archive_module
from fda_sbom.jobs.archive import extract_archive
from fda_sbom.jobs.errors import UnsafeArchive

# A member spec is ("file", name, data) | ("dir", name) | ("symlink", name, target)
# | ("hardlink", name, target) | ("device", name) | ("fifo", name).
FORMATS = ["zip", "tar", "tgz"]
BOTH_FORMATS = pytest.mark.parametrize("fmt", FORMATS)


def build(path: Path, fmt: str, members) -> Path:
    if fmt == "zip":
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf, warnings.catch_warnings():
            warnings.simplefilter("ignore")  # duplicate names are the point of some tests
            for m in members:
                kind, name = m[0], m[1]
                if kind == "file":
                    zf.writestr(name, m[2])
                elif kind == "dir":
                    zf.writestr(name if name.endswith("/") else name + "/", b"")
                elif kind == "symlink":
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    zf.writestr(info, m[2])
                else:
                    raise AssertionError("not representable in zip")
        return path
    with tarfile.open(path, "w:gz" if fmt == "tgz" else "w", format=tarfile.PAX_FORMAT) as tf:
        for m in members:
            kind, name = m[0], m[1]
            info = tarfile.TarInfo(name)
            info.mode = 0o777
            if kind == "file":
                info.size = len(m[2])
                tf.addfile(info, io.BytesIO(m[2]))
                continue
            info.type = {"dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
                         "device": tarfile.CHRTYPE, "fifo": tarfile.FIFOTYPE}[kind]
            if kind in ("symlink", "hardlink"):
                info.linkname = m[2]
            tf.addfile(info)
    return path


def tree(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*"))


@pytest.fixture
def area(tmp_path):
    (tmp_path / "out").mkdir()
    return tmp_path / "out"


def extract(tmp_path, area, fmt, members, **limits):
    archive = build(tmp_path / f"a.{fmt}", fmt, members)
    return extract_archive(archive, area / "dest", **limits)


def reject(tmp_path, area, fmt, members, **limits):
    with pytest.raises(UnsafeArchive) as err:
        extract(tmp_path, area, fmt, members, **limits)
    assert not (area / "dest").exists()
    assert list(area.iterdir()) == []
    return str(err.value)


# --------------------------------------------------------------- happy path

@BOTH_FORMATS
def test_normal_archive_extracts_regular_files(tmp_path, area, fmt):
    files = extract(tmp_path, area, fmt, [("dir", "src"), ("file", "src/main.c", b"int main;"),
                                          ("file", "README", b"hi")])
    assert sorted(files) == [Path("README"), Path("src/main.c")]
    assert (area / "dest/src/main.c").read_bytes() == b"int main;"
    assert (area / "dest/README").read_bytes() == b"hi"


@BOTH_FORMATS
def test_dot_slash_prefix_and_root_dir_entry_are_accepted(tmp_path, area, fmt):
    files = extract(tmp_path, area, fmt, [("dir", "./"), ("file", "./a.txt", b"x")])
    assert files == [Path("a.txt")]


@BOTH_FORMATS
def test_permissions_are_0600_files_and_0700_directories(tmp_path, area, fmt):
    old = os.umask(0o000)
    try:
        extract(tmp_path, area, fmt, [("dir", "d"), ("file", "d/f", b"x"), ("file", "g", b"y")])
    finally:
        os.umask(old)
    mode = lambda p: stat.S_IMODE(p.stat().st_mode)  # noqa: E731
    assert mode(area / "dest") == mode(area / "dest/d") == 0o700
    assert mode(area / "dest/d/f") == mode(area / "dest/g") == 0o600


@BOTH_FORMATS
def test_nested_archive_is_extracted_as_a_plain_file(tmp_path, area, fmt):
    inner = tmp_path / "inner.zip"
    build(inner, "zip", [("file", "secret.txt", b"deep")])
    inner_bytes = inner.read_bytes()
    files = extract(tmp_path, area, fmt, [("file", "inner.zip", inner_bytes)])
    assert files == [Path("inner.zip")]
    assert (area / "dest/inner.zip").read_bytes() == inner_bytes
    assert tree(area / "dest") == ["inner.zip"]


def test_format_is_decided_by_magic_bytes_not_extension(tmp_path, area):
    archive = build(tmp_path / "looks_like.tar.gz", "zip", [("file", "a.txt", b"x")])
    assert extract_archive(archive, area / "dest") == [Path("a.txt")]


def test_empty_archive_returns_no_files(tmp_path, area):
    assert extract(tmp_path, area, "zip", []) == []
    assert (area / "dest").is_dir()


@BOTH_FORMATS
def test_hostile_but_safe_names_stay_inside_dest(tmp_path, area, fmt):
    names = ["\u202egnp.exe", "r\u00e9sum\u00e9.txt", "dir/\u05e9\u05dc\u05d5\u05dd.txt", "a b.txt"]
    files = extract(tmp_path, area, fmt, [("file", n, b"x") for n in names])
    assert sorted(str(f) for f in files) == sorted(names)
    for f in files:
        assert (area / "dest" / f).resolve().is_relative_to((area / "dest").resolve())


# ------------------------------------------------------------ member names

BAD_NAMES = [
    "../evil", "/abs", "a/../../b", "C:\\x", "c:/x", "..\\evil", "a\\..\\..\\b", "/etc/passwd",
    "a/../b", "..", "a//b", "x" * 256, "a/" * 600 + "f",
]


@BOTH_FORMATS
@pytest.mark.parametrize("name", BAD_NAMES)
def test_hostile_member_name_is_rejected_and_nothing_is_extracted(tmp_path, area, fmt, name):
    # a good member first: it must be gone after the failure
    reject(tmp_path, area, fmt, [("file", "good.txt", b"ok"), ("file", name, b"evil")])
    assert not (tmp_path / "evil").exists()
    assert not Path("/abs").exists()


@BOTH_FORMATS
def test_message_is_constant_and_never_echoes_the_member_name(tmp_path, area, fmt):
    message = reject(tmp_path, area, fmt, [("file", "../secret-customer-name", b"x")])
    assert "secret" not in message
    assert message == "archive member name rejected"


def test_zip_nul_in_member_name_is_rejected(tmp_path, area):
    archive = build(tmp_path / "a.zip", "zip", [("file", "aXb", b"x")])
    archive.write_bytes(archive.read_bytes().replace(b"aXb", b"a\x00b"))
    with pytest.raises(UnsafeArchive, match="archive member name rejected"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_tar_control_character_in_member_name_is_rejected(tmp_path, area):
    reject(tmp_path, area, "tar", [("file", "a\nb", b"x")])


@BOTH_FORMATS
def test_duplicate_member_names_are_rejected(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("file", "a.txt", b"1"), ("file", "a.txt", b"2")])


@BOTH_FORMATS
def test_duplicate_after_normalization_is_rejected(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("file", "a/b.txt", b"1"), ("file", "./a/b.txt", b"2")])


@BOTH_FORMATS
def test_file_and_directory_with_the_same_name_are_rejected(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("dir", "a"), ("file", "a", b"x")])


@BOTH_FORMATS
def test_file_below_a_file_is_rejected(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("file", "a", b"x"), ("file", "a/b", b"y")])


@BOTH_FORMATS
def test_5000_level_deep_directories_hit_the_total_name_cap(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("dir", "d/" * 5000)])


def test_tar_with_empty_member_name_is_rejected(tmp_path, area):
    reject(tmp_path, area, "tar", [("file", "", b"x")])


# -------------------------------------------------------------- member types

@BOTH_FORMATS
def test_symlink_member_is_rejected_not_skipped(tmp_path, area, fmt):
    assert reject(tmp_path, area, fmt, [("file", "a.txt", b"x"), ("symlink", "link", "/etc/passwd")]) \
        == "archive member type not allowed"


@pytest.mark.parametrize("kind", ["hardlink", "device", "fifo"])
def test_tar_special_members_are_rejected(tmp_path, area, kind):
    reject(tmp_path, area, "tar", [("file", "a.txt", b"x"), (kind, "m", "a.txt")])


# ------------------------------------------------------------------- limits

@BOTH_FORMATS
def test_member_declared_larger_than_the_cap_is_rejected(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("file", "big", b"x" * 200)], max_total_bytes=100, max_ratio=10_000)


@BOTH_FORMATS
def test_total_larger_than_the_cap_is_rejected(tmp_path, area, fmt):
    members = [("file", f"f{i}", os.urandom(60)) for i in range(2)]
    reject(tmp_path, area, fmt, members, max_total_bytes=100, max_ratio=10_000)


@BOTH_FORMATS
def test_total_exactly_at_the_cap_is_accepted(tmp_path, area, fmt):
    members = [("file", f"f{i}", os.urandom(50)) for i in range(2)]
    assert len(extract(tmp_path, area, fmt, members, max_total_bytes=100, max_ratio=10_000)) == 2


@BOTH_FORMATS
def test_too_many_files_is_rejected(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("file", f"f{i}", b"x") for i in range(4)], max_files=3)


@BOTH_FORMATS
def test_exactly_max_files_is_accepted(tmp_path, area, fmt):
    assert len(extract(tmp_path, area, fmt, [("file", f"f{i}", b"x") for i in range(3)], max_files=3)) == 3


@pytest.mark.parametrize("fmt", ["zip", "tgz"])
def test_high_compression_ratio_is_rejected(tmp_path, area, fmt):
    assert reject(tmp_path, area, fmt, [("file", "zeros", b"\0" * 2_000_000)]) == "archive limit exceeded"


def test_ratio_limit_is_total_uncompressed_over_archive_size(tmp_path, area):
    archive = build(tmp_path / "a.zip", "zip", [("file", "zeros", b"\0" * 100_000)])
    ratio = 100_000 // archive.stat().st_size
    with pytest.raises(UnsafeArchive):
        extract_archive(archive, area / "d1", max_ratio=ratio - 1)
    assert extract_archive(archive, area / "d2", max_ratio=ratio + 2) == [Path("zeros")]


def test_zip_header_declaring_less_than_the_real_size_never_yields_a_truncated_file(tmp_path, area):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", os.urandom(2000))
        zf.infolist()[0].file_size = 10  # the central directory now lies
    with pytest.raises(UnsafeArchive):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_actual_size_is_counted_while_streaming(tmp_path, area, monkeypatch):
    """The byte count comes from what is read, not from the declared size."""
    from fda_sbom.jobs import archive as archive_module
    path = build(tmp_path / "a.zip", "zip", [("file", "a.txt", b"x" * 500)])
    monkeypatch.setattr(archive_module, "_declared_total", lambda infos: 0)  # defeat the up-front checks
    monkeypatch.setattr(archive_module._Sink, "declare", lambda self, size: None)
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(path, area / "dest", max_total_bytes=100, max_ratio=10_000)
    assert not (area / "dest").exists()


@pytest.mark.parametrize("fmt", ["tar", "tgz"])
def test_tar_stream_is_capped_even_when_the_bytes_are_not_file_content(tmp_path, area, fmt):
    path = tmp_path / "a.tar"
    mode = "w:gz" if fmt == "tgz" else "w"
    with tarfile.open(path, mode, format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("a.txt")
        info.pax_headers = {"comment": "x" * 200_000}  # header bytes, not counted as file data
        tf.addfile(info)
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(path, area / "dest", max_total_bytes=100, max_files=1, max_ratio=10_000)
    assert not (area / "dest").exists()


# --------------------------------------------------------- encryption/corruption

def test_encrypted_zip_member_is_rejected(tmp_path, area):
    path = build(tmp_path / "a.zip", "zip", [("file", "a.txt", b"x")])
    raw = bytearray(path.read_bytes())
    # set the "encrypted" bit (0x1) in the general purpose flags of the central directory entry
    central = raw.index(b"PK\x01\x02")
    raw[central + 8] |= 0x1
    path.write_bytes(bytes(raw))
    with pytest.raises(UnsafeArchive, match="archive encrypted"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


@pytest.mark.parametrize("fmt", FORMATS)
def test_truncated_archive_is_rejected(tmp_path, area, fmt):
    path = build(tmp_path / "a", fmt, [("file", "a.txt", os.urandom(5000)), ("file", "b.txt", os.urandom(5000))])
    path.write_bytes(path.read_bytes()[: path.stat().st_size // 2])
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_corrupt_gzip_stream_is_rejected(tmp_path, area):
    path = tmp_path / "a.tgz"
    path.write_bytes(b"\x1f\x8b" + os.urandom(200))
    with pytest.raises(UnsafeArchive):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_gzip_that_is_not_a_tar_is_rejected(tmp_path, area):
    path = tmp_path / "a.gz"
    path.write_bytes(gzip.compress(b"just some text, not a tar archive" * 50))
    with pytest.raises(UnsafeArchive):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


@pytest.mark.parametrize("content", [b"", b"hello world", b"MZ\x90\x00" + b"\0" * 600, b"7z\xbc\xaf\x27\x1c" + b"\0" * 600])
def test_unknown_magic_is_rejected(tmp_path, area, content):
    path = tmp_path / "a.zip"  # the extension lies on purpose
    path.write_bytes(content)
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_missing_archive_is_rejected_without_the_path(tmp_path, area):
    with pytest.raises(UnsafeArchive) as err:
        extract_archive(tmp_path / "nope-secret.zip", area / "dest")
    assert "secret" not in str(err.value)
    assert not (area / "dest").exists()


def test_archive_that_is_a_symlink_is_refused(tmp_path, area):
    real = build(tmp_path / "real.zip", "zip", [("file", "a.txt", b"x")])
    link = tmp_path / "link.zip"
    link.symlink_to(real)
    with pytest.raises(UnsafeArchive):
        extract_archive(link, area / "dest")
    assert not (area / "dest").exists()


# ------------------------------------------------------------- destination

def test_existing_destination_is_refused_and_left_untouched(tmp_path, area):
    archive = build(tmp_path / "a.zip", "zip", [("file", "a.txt", b"x")])
    (area / "dest").mkdir()
    (area / "dest" / "keep").write_text("mine")
    with pytest.raises(UnsafeArchive, match="archive destination rejected"):
        extract_archive(archive, area / "dest")
    assert (area / "dest" / "keep").read_text() == "mine"
    assert tree(area / "dest") == ["keep"]


def test_destination_that_is_a_symlink_is_refused(tmp_path, area):
    archive = build(tmp_path / "a.zip", "zip", [("file", "a.txt", b"x")])
    outside = tmp_path / "outside"
    outside.mkdir()
    (area / "dest").symlink_to(outside)
    with pytest.raises(UnsafeArchive):
        extract_archive(archive, area / "dest")
    assert list(outside.iterdir()) == []


def test_destination_whose_parent_is_a_symlink_is_refused(tmp_path):
    archive = build(tmp_path / "a.zip", "zip", [("file", "a.txt", b"x")])
    outside = tmp_path / "outside"
    outside.mkdir()
    (tmp_path / "planted").symlink_to(outside)
    with pytest.raises(UnsafeArchive, match="archive destination rejected"):
        extract_archive(archive, tmp_path / "planted" / "dest")
    assert list(outside.iterdir()) == []


def test_destination_with_a_missing_parent_is_refused(tmp_path):
    archive = build(tmp_path / "a.zip", "zip", [("file", "a.txt", b"x")])
    with pytest.raises(UnsafeArchive, match="archive destination rejected"):
        extract_archive(archive, tmp_path / "missing" / "dest")
    assert not (tmp_path / "missing").exists()


# ------------------------------------------- hostile tar headers, default limits

def _tar_header(name: bytes, typeflag: bytes, size: int, size_field: bytes | None = None,
                prefix: bytes = b"") -> bytes:
    block = bytearray(512)
    block[0:len(name)] = name
    block[100:108] = b"0000644\0"
    block[124:136] = size_field if size_field is not None else b"%011o\0" % size
    block[136:148] = b"00000000000\0"
    block[156:157] = typeflag
    block[345:345 + len(prefix)] = prefix
    block[257:263] = b"ustar\0"
    block[263:265] = b"00"
    block[148:156] = b"        "
    block[148:156] = b"%06o\0 " % sum(block)
    return bytes(block)


def _write_tgz(path: Path, chunks) -> Path:
    with gzip.GzipFile(path, "wb", compresslevel=1) as out:
        for chunk in chunks:
            out.write(chunk)
    return path


def _zeros(total: int):
    block = b"\0" * (1024 * 1024)
    for _ in range(total // len(block)):
        yield block


def _bounded(archive: Path, dest: Path):
    """Extract with default limits; return (error or None, seconds, peak traced bytes)."""
    import time
    import tracemalloc
    tracemalloc.start()
    started = time.perf_counter()
    error = None
    try:
        extract_archive(archive, dest)
    except UnsafeArchive as e:
        error = e
    elapsed = time.perf_counter() - started
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return error, elapsed, peak


@pytest.mark.slow
@pytest.mark.parametrize("kind, mib", [(b"x", 510), (b"L", 400)])
def test_huge_pax_or_gnu_longname_header_is_rejected_fast_with_flat_memory(tmp_path, area, kind, mib):
    size = mib * 1024 * 1024
    archive = _write_tgz(tmp_path / "a.tgz", [_tar_header(b"pax" if kind == b"x" else b"././@LongLink", kind, size),
                                              *_zeros(size)])
    assert archive.stat().st_size < 5_000_000  # a small archive that would expand to hundreds of MB
    error, elapsed, peak = _bounded(archive, area / "dest")
    assert str(error) == "archive limit exceeded"
    assert elapsed < 5
    assert peak < 200 * 1024 * 1024
    assert not (area / "dest").exists()


@pytest.mark.slow
def test_a_million_dot_entries_are_counted_against_max_files(tmp_path, area):
    block = _tar_header(b"./", b"5", 0)
    archive = _write_tgz(tmp_path / "a.tgz", (block * 1000 for _ in range(1000)))
    error, elapsed, peak = _bounded(archive, area / "dest")
    assert str(error) == "archive limit exceeded"
    assert elapsed < 5
    assert peak < 200 * 1024 * 1024
    assert not (area / "dest").exists()


def test_repeated_dot_entries_are_bounded_by_their_own_counter(tmp_path, area):
    assert extract(tmp_path, area, "tar", [("dir", "./")] * 1000) == []
    shutil.rmtree(area / "dest")
    reject(tmp_path, area, "tar", [("dir", "./")] * 1001)


def test_small_pax_header_still_extracts(tmp_path, area):
    path = tmp_path / "a.tgz"
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("a.txt")
        info.size = 1
        info.pax_headers = {"comment": "x" * 1000}
        tf.addfile(info, io.BytesIO(b"x"))
    assert extract_archive(path, area / "dest") == [Path("a.txt")]


def test_gnu_long_member_name_still_extracts(tmp_path, area):
    name = "d/" + "n" * 200 + ".txt"
    path = tmp_path / "a.tgz"
    with tarfile.open(path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo(name)
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    assert extract_archive(path, area / "dest") == [Path(name)]


def test_directory_as_archive_path_is_refused(tmp_path, area):
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(tmp_path, area / "dest")
    assert not (area / "dest").exists()


# ----------------------------- header tracking is tarfile's own (round 2), real byte-built archives

def _pad(data: bytes) -> bytes:
    return data + b"\0" * (-len(data) % 512)


def _pax_payload(total: int) -> bytes:
    """A valid PAX payload of exactly `total` bytes (16-byte records, last one stretched)."""
    full, extra = divmod(total, 16)
    records = [b"16 comment=xxxx\n"] * (full - 1)
    last = 16 + extra
    records.append(b"%d comment=%s\n" % (last, b"x" * (last - 12)))
    payload = b"".join(records)
    assert len(payload) == total
    return payload


def _tar_with_pax(path: Path, payload_size: int, trailer: bool = True) -> Path:
    payload = _pax_payload(payload_size)
    chunks = [_tar_header(b"pax", b"x", len(payload)), _pad(payload),
              _tar_header(b"a.txt", b"0", 1), _pad(b"x")]
    if trailer:
        chunks.append(b"\0" * 1024)
    return _write_tgz(path, chunks)


def _assert_limit(archive: Path, dest: Path, **limits):
    import time
    import tracemalloc
    tracemalloc.start()
    started = time.perf_counter()
    with pytest.raises(UnsafeArchive) as err:
        extract_archive(archive, dest, **limits)
    elapsed = time.perf_counter() - started
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert str(err.value) == "archive limit exceeded"
    assert elapsed < 5
    assert peak < 200 * 1024 * 1024
    assert not dest.exists()


def test_nul_inside_the_size_field_of_a_longname_header_cannot_hide_its_size(tmp_path, area):
    size = 400 * 1024 * 1024
    field = b"%010o" % size + b"\0X"  # tarfile reads 400 MiB; a naive parser reads 0
    archive = _write_tgz(tmp_path / "a.tgz", [_tar_header(b"././@LongLink", b"L", size, field), *_zeros(size)])
    _assert_limit(archive, area / "dest")


@pytest.mark.slow
@pytest.mark.parametrize("garbage", [0, 6 * 1024 * 1024])
def test_pax_size_record_cannot_hide_a_following_oversized_header(tmp_path, area, garbage):
    size = 510 * 1024 * 1024
    payload = b"10 size=0\n"  # tarfile now skips 0 bytes after the next header, not its ustar size
    archive = _write_tgz(tmp_path / "a.tgz", [
        _tar_header(b"pax", b"x", len(payload)), _pad(payload),
        _tar_header(b"a", b"0", 512),  # ustar says 512 data bytes follow; the pax size=0 says none
        _tar_header(b"././@LongLink", b"L", size), *_zeros(size)])
    if garbage:
        with open(archive, "ab") as f:
            f.write(os.urandom(garbage))  # trailing bytes after the gzip stream
    # the pax "size" record is refused as soon as its member is returned (it would have
    # desynchronised any second parser); the hidden header is never reached
    _assert_rejected(archive, area / "dest", "archive member type not allowed")


@pytest.mark.slow
def test_thousands_of_maximum_size_pax_headers_hit_the_total_header_cap(tmp_path, area):
    payload = b"5 a=\n" * 12_288  # 60 KiB of 5-byte records: cheap to build, expensive to parse
    head = _tar_header(b"pax", b"x", len(payload)) + payload
    archive = _write_tgz(tmp_path / "a.tgz", (head + _tar_header(b"f%d" % i, b"0", 0) for i in range(8000)))
    _assert_limit(archive, area / "dest")


def test_scaled_down_pax_flood_with_a_lowered_total_cap(tmp_path, area):
    payload = b"5 a=\n" * 1000
    head = _tar_header(b"pax", b"x", len(payload)) + _pad(payload)
    archive = _write_tgz(tmp_path / "a.tgz", (head + _tar_header(b"f%d" % i, b"0", 0) for i in range(100)))
    _assert_limit(archive, area / "dest", max_header_bytes=20_000)


def test_pax_header_of_exactly_64_kib_is_accepted(tmp_path, area):
    assert extract_archive(_tar_with_pax(tmp_path / "a.tgz", 64 * 1024), area / "dest") == [Path("a.txt")]


def test_pax_header_of_64_kib_plus_one_is_rejected(tmp_path, area):
    archive = _tar_with_pax(tmp_path / "a.tgz", 64 * 1024 + 1)
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_total_header_bytes_exactly_at_the_cap_pass_and_one_over_is_rejected(tmp_path, area):
    archive = _tar_with_pax(tmp_path / "a.tgz", 20_000)
    assert extract_archive(archive, area / "ok", max_header_bytes=20_000) == [Path("a.txt")]
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(archive, area / "over", max_header_bytes=19_999)
    assert not (area / "over").exists()


@pytest.mark.slow
def test_posix_format_tar_with_20000_long_named_entries_is_accepted(tmp_path, area):
    _posix_tar_roundtrip(tmp_path, area, 20_000)


def test_posix_format_tar_with_2000_long_named_entries_is_accepted(tmp_path, area):
    _posix_tar_roundtrip(tmp_path, area, 2_000)


def _posix_tar_roundtrip(tmp_path, area, count):
    path = tmp_path / "a.tgz"
    with tarfile.open(path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
        for i in range(count):
            info = tarfile.TarInfo("d/" + "n" * 200 + f"{i:05d}.txt")
            info.size = 1
            info.pax_headers = {"atime": "1700000000.123456789", "ctime": "1700000000.987654321"}
            tf.addfile(info, io.BytesIO(b"x"))
    assert len(extract_archive(path, area / "dest")) == count


def test_the_checked_tarinfo_class_is_actually_used(tmp_path, area, monkeypatch):
    seen = []
    real = archive_module._checked_tarinfo

    def spy(budget):
        cls = real(budget)
        original = cls._proc_member

        def proc_member(self, tf):
            seen.append(self.type)
            return original(self, tf)

        cls._proc_member = proc_member
        return cls

    monkeypatch.setattr(archive_module, "_checked_tarinfo", spy)
    extract(tmp_path, area, "tar", [("file", "a.txt", b"x")])
    assert seen == [tarfile.REGTYPE]


def test_long_names_survive_pax_and_gnu_extraction(tmp_path, area):
    name = "d/" + "n" * 200 + ".txt"
    for fmt, dest in ((tarfile.PAX_FORMAT, "pax"), (tarfile.GNU_FORMAT, "gnu")):
        path = tmp_path / f"{dest}.tgz"
        with tarfile.open(path, "w:gz", format=fmt) as tf:
            info = tarfile.TarInfo(name)
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))
        assert extract_archive(path, area / dest) == [Path(name)]


def test_bad_checksum_in_the_middle_is_an_error_not_a_silent_end(tmp_path, area):
    path = build(tmp_path / "a.tar", "tar", [("file", f"f{i}", b"x") for i in range(3)])
    raw = bytearray(path.read_bytes())
    start = next(i for i in range(512, len(raw), 512) if raw[i:i + 2] == b"f1")  # header of the 2nd member
    raw[start + 148:start + 156] = b"0000001\0"  # wrong checksum
    path.write_bytes(bytes(raw))
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_garbage_after_the_end_of_a_tar_gz_is_refused(tmp_path, area):
    archive = build(tmp_path / "a.tgz", "tgz", [("file", "a.txt", b"x")])
    assert extract_archive(archive, area / "plain") == [Path("a.txt")]
    with open(archive, "ab") as f:
        f.write(os.urandom(1024))
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(archive, area / "padded")
    assert not (area / "padded").exists()


def test_fifo_as_archive_path_is_refused_without_hanging(tmp_path, area):
    import threading
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    outcome = []

    def attempt():
        try:
            extract_archive(fifo, area / "dest")
        except UnsafeArchive as e:
            outcome.append(str(e))

    worker = threading.Thread(target=attempt, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive()
    assert outcome == ["archive unreadable or unsupported"]


# ------------------------------ round 3: sparse maps, global headers, end markers, names

def _record(key: bytes, value: bytes) -> bytes:
    body = b" " + key + b"=" + value + b"\n"
    length = len(body) + 1
    while len(b"%d" % length) + len(body) != length:
        length = len(b"%d" % length) + len(body)
    return b"%d" % length + body


def _pax(kind: bytes, name: bytes, payload: bytes) -> bytes:
    return _tar_header(name, kind, len(payload)) + _pad(payload)


def _tar(path: Path, *chunks: bytes, gz: bool = True) -> Path:
    if gz:
        return _write_tgz(path, chunks)
    path.write_bytes(b"".join(chunks))
    return path


def _assert_rejected(archive: Path, dest: Path, message: str, seconds: float = 5, **limits):
    import time
    import tracemalloc
    tracemalloc.start()
    started = time.perf_counter()
    with pytest.raises(UnsafeArchive) as err:
        extract_archive(archive, dest, **limits)
    elapsed = time.perf_counter() - started
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert str(err.value) == message
    assert elapsed < seconds
    assert peak < 200 * 1024 * 1024
    assert not dest.exists()


def test_pax_sparse_1_0_map_bomb_is_refused_before_the_map_is_read(tmp_path, area):
    entries = 20_000_000
    first = b"%d\n" % entries
    map_size = len(first) + 2 * entries  # about 40 MB of "0\n" lines (tiny once compressed)

    def chunks():
        yield _pax(b"x", b"pax", _record(b"GNU.sparse.major", b"1") + _record(b"GNU.sparse.minor", b"0")
                   + _record(b"GNU.sparse.name", b"a") + _record(b"GNU.sparse.realsize", b"1"))
        yield _tar_header(b"a", b"0", map_size)
        yield first
        for _ in range(map_size // 2000):
            yield b"0\n" * 1000

    archive = _write_tgz(tmp_path / "a.tgz", chunks())
    assert archive.stat().st_size < 1_000_000
    _assert_rejected(archive, area / "dest", "archive member type not allowed", seconds=1)


@pytest.mark.parametrize("records", [
    [(b"GNU.sparse.size", b"10"), (b"GNU.sparse.numblocks", b"1"), (b"GNU.sparse.offset", b"0"),
     (b"GNU.sparse.numbytes", b"1")],  # 0.0
    [(b"GNU.sparse.map", b"0,1")],  # 0.1
])
def test_pax_sparse_0_x_is_refused(tmp_path, area, records):
    archive = _tar(tmp_path / "a.tgz", _pax(b"x", b"pax", b"".join(_record(k, v) for k, v in records)),
                   _tar_header(b"a", b"0", 1), _pad(b"x"), b"\0" * 1024)
    _assert_rejected(archive, area / "dest", "archive member type not allowed")


def test_old_gnu_sparse_header_is_refused(tmp_path, area):
    archive = _tar(tmp_path / "a.tgz", _tar_header(b"a", b"S", 1), _pad(b"x"), b"\0" * 1024)
    _assert_rejected(archive, area / "dest", "archive member type not allowed")


def test_global_pax_header_of_64_kib_distinct_keys_with_20000_directories_is_refused(tmp_path, area):
    payload = b""
    i = 0
    while len(payload) < 64_000:
        payload += _record(b"k%d" % i, b"")
        i += 1
    dirs = (_tar_header(b"d%d/" % n, b"5", 0) for n in range(20_000))
    archive = _write_tgz(tmp_path / "a.tgz", [_pax(b"g", b"g", payload), *dirs, b"\0" * 1024])
    _assert_rejected(archive, area / "dest", "archive limit exceeded")


def test_sixteen_large_global_pax_headers_are_refused(tmp_path, area):
    payload = b"".join(_record(b"k%d" % i, b"") for i in range(8000))[:60_000]
    payload = payload[:payload.rfind(b"\n") + 1]
    archive = _write_tgz(tmp_path / "a.tgz", [*(_pax(b"g", b"g", payload) for _ in range(16)),
                                              _tar_header(b"a", b"0", 0), b"\0" * 1024])
    _assert_rejected(archive, area / "dest", "archive limit exceeded")


def test_git_archive_style_global_header_is_accepted(tmp_path, area):
    comment = _record(b"comment", b"0123456789abcdef0123456789abcdef01234567")
    assert len(comment) == 52
    archive = _tar(tmp_path / "a.tgz", _pax(b"g", b"pax_global_header", comment),
                   _tar_header(b"a.txt", b"0", 1), _pad(b"x"), b"\0" * 1024)
    assert extract_archive(archive, area / "dest") == [Path("a.txt")]
    assert (area / "dest" / "a.txt").read_bytes() == b"x"


def test_global_header_total_just_over_1_kib_is_refused(tmp_path, area):
    ok = _record(b"comment", b"x" * 1000)
    assert len(ok) <= 1024
    archive = _tar(tmp_path / "ok.tgz", _pax(b"g", b"g", ok), _tar_header(b"a", b"0", 0), b"\0" * 1024)
    assert extract_archive(archive, area / "ok") == [Path("a")]
    archive = _tar(tmp_path / "two.tgz", _pax(b"g", b"g", ok), _pax(b"g", b"g", _record(b"c", b"x" * 100)),
                   _tar_header(b"a", b"0", 0), b"\0" * 1024)
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(archive, area / "two")


def test_a_lone_zero_block_cannot_hide_the_members_after_it(tmp_path, area):
    archive = _tar(tmp_path / "a.tar", _tar_header(b"a.txt", b"0", 1), _pad(b"x"), b"\0" * 512,
                   _tar_header(b"hidden.txt", b"0", 1), _pad(b"y"), b"\0" * 1024, gz=False)
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


@pytest.mark.parametrize("trailer", [b"\0" * 1024, b"\0" * 10240, b"\0" * 512])
def test_proper_end_markers_are_accepted(tmp_path, area, trailer):
    archive = _tar(tmp_path / "a.tar", _tar_header(b"a.txt", b"0", 1), _pad(b"x"), trailer, gz=False)
    assert extract_archive(archive, area / "dest") == [Path("a.txt")]


def test_synthetic_pax_headers_beyond_the_8_mib_ceiling_are_refused(tmp_path, area):
    payload = _record(b"c", b"x" * 900) * 60  # 55 KB of few, large records: cheap to parse
    head = _tar_header(b"pax", b"x", len(payload)) + _pad(payload)
    archive = _write_tgz(tmp_path / "a.tgz", [*(head + _tar_header(b"f%d" % i, b"0", 0) for i in range(200)),
                                              b"\0" * 1024])  # a well-formed archive, so only the ceiling can refuse it
    _assert_rejected(archive, area / "dest", "archive limit exceeded", max_header_bytes=64 * 1024 * 1024)


def test_tar_member_name_that_is_not_utf8_is_rejected(tmp_path, area):
    path = tmp_path / "a.tar"
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as tf:
        info = tarfile.TarInfo("caf\udce9\udcff.txt")  # the bytes caf\xe9\xff.txt as tarfile decodes them
        info.size = 1
        tf.addfile(info, io.BytesIO(b"x"))
    assert b"caf\xe9\xff.txt" in path.read_bytes()
    with pytest.raises(UnsafeArchive, match="archive member name rejected"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_zip_member_name_that_is_not_utf8_is_rejected(tmp_path, area):
    path = build(tmp_path / "a.zip", "zip", [("file", "abcd", b"x")])
    raw = bytearray(path.read_bytes().replace(b"abcd", b"ab\xe9\xff"))
    for magic, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        raw[raw.index(magic) + offset + 1] |= 0x08  # general purpose bit 11: names are UTF-8
    path.write_bytes(bytes(raw))
    # zipfile never yields lone surrogates, so the BAD_NAME guard cannot be reached for zip
    # (the tar test covers it): here zipfile itself fails to decode the name.
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


# ------------------------- round 4: deep paths, size overrides, concatenation, repeated headers

def _timed(archive: Path, dest: Path, **limits):
    import time
    started = time.perf_counter()
    try:
        files = extract_archive(archive, dest, **limits)
        error = None
    except UnsafeArchive as e:
        files, error = None, e
    return files, error, time.perf_counter() - started


def _deep(depth: int, leaf: bytes) -> bytes:
    return b"a/" * depth + leaf


@pytest.mark.slow
def test_19999_files_at_125_levels_extract_quickly_and_stay_inside(tmp_path, area):
    _deep_ustar_roundtrip(tmp_path, area, 19_999)


def test_3000_files_at_125_levels_extract_quickly_and_stay_inside(tmp_path, area):
    _deep_ustar_roundtrip(tmp_path, area, 3_000)


def _deep_ustar_roundtrip(tmp_path, area, count):
    prefix = (b"a/" * 77)[:-1]  # ustar prefix: 77 components, no extended header at all
    headers = (_tar_header(b"a/" * 45 + b"%05d" % i, b"0", 0, prefix=prefix) for i in range(count))
    archive = _write_tgz(tmp_path / "a.tgz", [*headers, b"\0" * 1024])
    files, error, elapsed = _timed(archive, area / "dest")
    assert error is None and len(files) == count
    assert elapsed < 10
    assert (area / "dest" / Path(prefix.decode()) / Path(("a/" * 45) + "00000")).is_file()
    assert sum(len(d) for _, d, _ in os.walk(area / "dest")) == 122  # each directory created once


@pytest.mark.slow
def test_500_files_each_in_its_own_120_level_chain_hit_the_directory_cap(tmp_path, area):
    prefix = (b"a/" * 77)[:-1]
    headers = (_tar_header(b"a/" * 45 + b"f", b"0", 0, prefix=b"%05d" % i + prefix[5:]) for i in range(500))
    archive = _write_tgz(tmp_path / "a.tgz", [*headers, b"\0" * 1024])
    files, error, elapsed = _timed(archive, area / "dest")
    assert str(error) == "archive limit exceeded"
    assert elapsed < 10
    assert not (area / "dest").exists()


def _deep_longname_tar(path: Path, count: int) -> Path:
    def chunks():
        for i in range(count):
            name = _deep(505, b"f%05d" % i)
            yield _pax(b"L", b"././@LongLink", name + b"\0") + _tar_header(b"x", b"0", 0)
        yield b"\0" * 1024
    return _write_tgz(path, chunks())


@pytest.mark.slow
def test_2000_files_with_1000_character_names_extract_quickly(tmp_path, area):
    files, error, elapsed = _timed(_deep_longname_tar(tmp_path / "a.tgz", 2000), area / "dest")
    assert error is None and len(files) == 2000
    assert elapsed < 10


@pytest.mark.slow
def test_7000_files_with_1000_character_names_extract_quickly(tmp_path, area):
    files, error, elapsed = _timed(_deep_longname_tar(tmp_path / "a.tgz", 7000), area / "dest")
    assert error is None and len(files) == 7000
    assert elapsed < 10


def test_deep_pax_path_directories_extract_quickly(tmp_path, area):
    def chunks():
        for i in range(2000):
            yield _pax(b"x", b"pax", _record(b"path", _deep(495, b"d%05d/" % i))) + _tar_header(b"d", b"5", 0)
        yield b"\0" * 1024
    files, error, elapsed = _timed(_write_tgz(tmp_path / "a.tgz", chunks()), area / "dest")
    assert error is None and files == []
    assert elapsed < 10


def test_directories_created_implicitly_count_against_the_cap(tmp_path, area):
    archive = build(tmp_path / "a.tar", "tar", [("file", "a/b/c/d/e.txt", b"x")])
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(archive, area / "dest", max_dirs=3)  # a, a/b, a/b/c, a/b/c/d: four directories
    assert not (area / "dest").exists()
    assert extract_archive(archive, area / "ok", max_dirs=4) == [Path("a/b/c/d/e.txt")]


@BOTH_FORMATS
def test_traversal_and_clash_regressions_still_hold_after_the_directory_cache(tmp_path, area, fmt):
    reject(tmp_path, area, fmt, [("file", "a/b", b"1"), ("file", "a/b/c", b"2")])
    reject(tmp_path, area, fmt, [("file", "a/b/c", b"1"), ("file", "a/b", b"2")])
    reject(tmp_path, area, fmt, [("file", "ok/x", b"1"), ("file", "ok/../../escape", b"2")])
    assert not (tmp_path / "escape").exists()


# -- PAX size / sparse records would truncate what is written

def _tiny_member(data: bytes = b"x" * 1300) -> bytes:
    return _tar_header(b"a.txt", b"0", len(data)) + _pad(data)


@pytest.mark.parametrize("kind, records", [
    (b"x", [(b"GNU.sparse.realsize", b"3")]),
    (b"x", [(b"GNU.sparse.realsize", b"0")]),
    (b"x", [(b"size", b"3")]),
    (b"g", [(b"size", b"0")]),
    (b"g", [(b"size", b"-1")]),
    (b"g", [(b"GNU.sparse.realsize", b"5")]),
    (b"x", [(b"GNU.sparse.numblocks", b"1"), (b"GNU.sparse.offset", b"0"), (b"GNU.sparse.numbytes", b"1")]),
    (b"x", [(b"GNU.sparse.major", b"1"), (b"GNU.sparse.minor", b"1")]),
])
def test_pax_size_and_sparse_overrides_are_refused_not_written_truncated(tmp_path, area, kind, records):
    archive = _tar(tmp_path / "a.tar", _pax(kind, b"pax", b"".join(_record(k, v) for k, v in records)),
                   _tiny_member(), b"\0" * 1024, gz=False)
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_negative_pax_size_is_refused(tmp_path, area):
    archive = _tar(tmp_path / "a.tar", _pax(b"x", b"pax", _record(b"size", b"-1")), _tiny_member(),
                   b"\0" * 1024, gz=False)
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_unrelated_pax_records_do_not_trigger_the_override_check(tmp_path, area):
    archive = _tar(tmp_path / "a.tar", _pax(b"x", b"pax", _record(b"mtime", b"1700000000.5")
                                            + _record(b"path", b"renamed.txt")),
                   _tiny_member(b"hello"), b"\0" * 1024, gz=False)
    assert extract_archive(archive, area / "dest") == [Path("renamed.txt")]
    assert (area / "dest" / "renamed.txt").read_bytes() == b"hello"


# -- nothing may follow the end of the archive

def _small_tar(name: bytes, data: bytes = b"x") -> bytes:
    return _tar_header(name, b"0", len(data)) + _pad(data) + b"\0" * 1024


def test_archive_appended_to_archive_is_refused_in_every_framing(tmp_path, area):
    first, second = _small_tar(b"a.txt"), _small_tar(b"b.txt")
    padded = first + b"\0" * (10240 - len(first) % 10240)
    variants = {
        "plain": first + second,
        "plain_after_record_padding": padded + second,
        "one_gzip_stream": gzip.compress(first + second),
        "two_gzip_members": gzip.compress(first) + gzip.compress(second),
    }
    for name, data in variants.items():
        archive = tmp_path / f"{name}.bin"
        archive.write_bytes(data)
        with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
            extract_archive(archive, area / name)
        assert not (area / name).exists(), name


def test_nul_record_padding_after_the_end_is_accepted(tmp_path, area):
    first = _small_tar(b"a.txt")
    archive = tmp_path / "a.tar"
    archive.write_bytes(first + b"\0" * (10240 - len(first) % 10240))
    assert extract_archive(archive, area / "dest") == [Path("a.txt")]


# -- consecutive extended headers (Python applies the first, GNU tar the last)

@pytest.mark.parametrize("kind, payloads", [
    (b"x", [_record(b"path", b"first.txt"), _record(b"path", b"second.txt")]),
    (b"L", [b"first.txt\0", b"second.txt\0"]),
    (b"K", [b"first\0", b"second\0"]),
])
def test_consecutive_extended_headers_of_one_kind_are_refused(tmp_path, area, kind, payloads):
    archive = _tar(tmp_path / "a.tar", *(_pax(kind, b"hdr", p) for p in payloads), _tiny_member(b"x"),
                   b"\0" * 1024, gz=False)
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_a_single_extended_header_per_member_is_fine(tmp_path, area):
    archive = _tar(tmp_path / "a.tar",
                   _pax(b"x", b"hdr", _record(b"path", b"one.txt")), _tiny_member(b"1"),
                   _pax(b"x", b"hdr", _record(b"path", b"two.txt")), _tiny_member(b"2"), b"\0" * 1024, gz=False)
    assert extract_archive(archive, area / "dest") == [Path("one.txt"), Path("two.txt")]


# ----------------------- round 5: one extended header per member, payload scan, zip, caps

def _seq(path: Path, *headers, member: bytes = None) -> Path:
    """A tar of the given (kind, payload) headers followed by one regular member."""
    chunks = [_pax(kind, b"hdr", payload) for kind, payload in headers]
    chunks += [member if member is not None else _tiny_member(b"x"), b"\0" * 1024]
    return _tar(path, *chunks, gz=False)


X = lambda name: (b"x", _record(b"path", name))  # noqa: E731
XL = lambda name: (b"x", _record(b"linkpath", name))  # noqa: E731
XX = lambda name: (b"X", _record(b"path", name))  # noqa: E731
L = lambda name: (b"L", name + b"\0")  # noqa: E731
K = lambda name: (b"K", name + b"\0")  # noqa: E731
G = lambda: (b"g", _record(b"comment", b"c"))  # noqa: E731


@pytest.mark.parametrize("headers", [
    [X(b"x1"), L(b"gnu"), X(b"x2")],
    [L(b"l1"), X(b"x"), L(b"l2")],
    [X(b"x1"), K(b"k"), X(b"x2")],
    [L(b"l1"), K(b"k"), L(b"l2")],
    [X(b"x1"), G(), X(b"x2")],
    [L(b"l1"), G(), L(b"l2")],
    [X(b"x1"), XX(b"x2")],
    [XX(b"x1"), X(b"x2")],
    [X(b"x1"), XX(b"x2"), X(b"x3")],
    [L(b"long.txt"), X(b"pax.txt")],  # Python takes L, GNU tar takes the pax path
    [L(b"l1"), XL(b"target"), L(b"l2")],
    [X(b"a"), X(b"b")],
    [L(b"a"), L(b"b")],
    [K(b"a"), K(b"b")],
    [K(b"a"), L(b"b")],
    [X(b"a"), G()],  # pins the guard against a global header after a per-member one
])
def test_more_than_one_per_member_header_is_refused(tmp_path, area, headers):
    archive = _seq(tmp_path / "a.tar", *headers)
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


@pytest.mark.parametrize("headers, expected", [
    ([L(b"long.txt")], "long.txt"),
    ([X(b"pax.txt")], "pax.txt"),
    ([K(b"linkname")], "a.txt"),  # a link name on a regular file changes nothing we write
    ([G(), X(b"after-global.txt")], "after-global.txt"),
    ([G()], "a.txt"),
])
def test_one_extended_header_per_member_is_accepted(tmp_path, area, headers, expected):
    assert extract_archive(_seq(tmp_path / "a.tar", *headers), area / "dest") == [Path(expected)]


def test_headers_for_different_members_do_not_add_up(tmp_path, area):
    archive = _tar(tmp_path / "a.tar", _pax(b"L", b"hdr", b"one.txt\0"), _tiny_member(b"1"),
                   _pax(b"x", b"hdr", _record(b"path", b"two.txt")), _tiny_member(b"2"), b"\0" * 1024, gz=False)
    assert extract_archive(archive, area / "dest") == [Path("one.txt"), Path("two.txt")]


@pytest.mark.parametrize("record", [(b"path", b"renamed"), (b"linkpath", b"target")])
def test_a_global_header_with_path_or_linkpath_is_refused(tmp_path, area, record):
    archive = _seq(tmp_path / "a.tar", (b"g", _record(*record)))
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(archive, area / "dest")


@pytest.mark.parametrize("headers", [
    [(b"x", _record(b"comment", b"c")), K(b"k"), (b"x", _record(b"GNU.sparse.realsize", b"512"))],
    [X(b"a"), L(b"b"), (b"x", _record(b"size", b"3"))],
    [(b"x", _record(b"size", b"3")), G(), X(b"b")],
    [XX(b"a"), (b"x", _record(b"GNU.sparse.realsize", b"1"))],
    [(b"x", _record(b"comment", b"c")), L(b"b"), (b"x", _record(b"size", b"1"))],
])
def test_split_extended_headers_cannot_smuggle_a_size_override(tmp_path, area, headers):
    visible = _tar_header(b"visible.bin", b"0", 1536) + _pad(b"v" * 512) + _tar_header(b"HIDDEN.txt", b"0", 8) \
        + _pad(b"hidden!!")
    archive = _seq(tmp_path / "a.tar", *headers, member=visible)
    with pytest.raises(UnsafeArchive):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


@pytest.mark.parametrize("payload, message", [
    (_record(b"size", b"1"), "archive member type not allowed"),
    (_record(b"GNU.sparse.name", b"a"), "archive member type not allowed"),
    (_record(b"comment", b"c") + _record(b"GNU.sparse.major", b"1"), "archive member type not allowed"),
    (b"12 comment=x", "archive unreadable or unsupported"),  # length beyond the payload, no newline
    (b"11 comment=x\n", "archive unreadable or unsupported"),  # length does not match
    (b"abc path=x\n", "archive unreadable or unsupported"),  # length is not a number
    (b"9 nokey\n", "archive unreadable or unsupported"),  # no "="
    (b"6 =abc\n", "archive unreadable or unsupported"),  # empty key
])
def test_the_pax_payload_scan_judges_records_on_its_own(payload, message):
    with pytest.raises(UnsafeArchive, match=message):
        archive_module._scan_pax(payload, len(payload), False)


def test_the_pax_payload_scan_accepts_ordinary_records():
    payload = _record(b"path", b"a/b.txt") + _record(b"mtime", b"1700000000.5") + _record(b"comment", b"size")
    archive_module._scan_pax(payload, len(payload), False)  # "size" as a VALUE is fine
    archive_module._scan_pax(b"", 0, True)


@pytest.mark.parametrize("payload", [b"garbage", b"1 \n", b"99999999 x=y\n"])
def test_a_malformed_extended_header_in_an_archive_is_unreadable(tmp_path, area, payload):
    archive = _seq(tmp_path / "a.tar", (b"x", payload))
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


# -- zip

def test_zip_entry_with_directory_attributes_but_a_file_name_is_refused(tmp_path, area):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo("manifest.txt")
        info.external_attr = (stat.S_IFDIR | 0o755) << 16
        zf.writestr(info, b"requests==2.0\n")
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_zip_directory_entry_carrying_data_is_refused(tmp_path, area):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("d/", b"hidden payload")
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(path, area / "dest")


def _eocd(entries: int, comment_len: int = 0) -> bytes:
    import struct
    return struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, min(entries, 0xFFFF), min(entries, 0xFFFF), 0, 0, comment_len)


def test_a_normal_zip_passes_the_entry_precheck(tmp_path, area):
    assert extract(tmp_path, area, "zip", [("file", "a.txt", b"x")]) == [Path("a.txt")]


def test_a_failing_cleanup_does_not_replace_the_unsafe_archive_error(tmp_path, area, monkeypatch):
    def boom(*a, **k):
        raise MemoryError

    monkeypatch.setattr(archive_module.shutil, "rmtree", boom)
    archive = build(tmp_path / "a.tar", "tar", [("file", "../evil", b"x")])
    with pytest.raises(UnsafeArchive, match="archive member name rejected"):
        extract_archive(archive, area / "dest")
    monkeypatch.undo()
    shutil.rmtree(area / "dest")


def test_memory_error_while_reading_is_reported_as_unsafe_archive(tmp_path, area, monkeypatch):
    archive = build(tmp_path / "a.zip", "zip", [("file", "a.txt", b"x")])

    def boom(*a, **k):
        raise MemoryError

    monkeypatch.setattr(archive_module.zipfile, "ZipFile", boom)
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


# -- cap semantics: files, unique directories, dots

def _project_tar(path: Path, files: int, dirs: int) -> Path:
    def chunks():
        for d in range(dirs):
            yield _tar_header(b"d%d/" % d, b"5", 0)
        for f in range(files):
            yield _tar_header(b"d%d/f%d" % (f % dirs, f), b"0", 0)
        yield b"\0" * 1024
    return _tar(path, *chunks(), gz=False)


@pytest.mark.slow
def test_15000_files_in_6000_directories_with_directory_entries_are_accepted(tmp_path, area):
    files, error, elapsed = _timed(_project_tar(tmp_path / "a.tar", 15_000, 6_000), area / "dest")
    assert error is None and len(files) == 15_000
    assert elapsed < 10


@pytest.mark.slow
def test_zip_with_15000_files_and_6000_directory_entries_is_accepted(tmp_path, area):
    path = tmp_path / "a.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
        for d in range(6_000):
            zf.writestr(f"d{d}/", b"")
        for f in range(15_000):
            zf.writestr(f"d{f % 6_000}/f{f}", b"")
    files, error, elapsed = _timed(path, area / "dest")
    assert error is None and len(files) == 15_000
    assert elapsed < 10


@pytest.mark.slow
def test_20001_files_are_refused_and_20000_accepted(tmp_path, area):
    files, error, _ = _timed(_project_tar(tmp_path / "ok.tar", 20_000, 1), area / "ok")
    assert error is None and len(files) == 20_000
    files, error, _ = _timed(_project_tar(tmp_path / "over.tar", 20_001, 1), area / "over")
    assert str(error) == "archive limit exceeded"
    assert not (area / "over").exists()


@pytest.mark.slow
def test_20001_unique_directories_are_refused_and_20000_accepted(tmp_path, area):
    def dirs(count):
        return _tar(tmp_path / f"d{count}.tar", *(_tar_header(b"d%d/" % i, b"5", 0) for i in range(count)),
                    b"\0" * 1024, gz=False)

    files, error, _ = _timed(dirs(20_000), area / "ok")
    assert error is None and files == []
    files, error, _ = _timed(dirs(20_001), area / "over")
    assert str(error) == "archive limit exceeded"
    assert not (area / "over").exists()


def test_a_file_whose_path_is_already_an_implicit_directory_is_a_name_clash(tmp_path, area):
    archive = build(tmp_path / "a.tar", "tar", [("file", "a/b/c", b"1"), ("file", "a/b", b"2")])
    with pytest.raises(UnsafeArchive, match="archive member name rejected"):
        extract_archive(archive, area / "dest")


# ------------------------------------------------------------------ Task 12a-c

def _victim() -> bytes:
    return _tar_header(b"visible.bin", b"0", 1536) + _pad(b"v" * 512) + _tar_header(b"HIDDEN.txt", b"0", 8) \
        + _pad(b"hidden!!")


@pytest.mark.parametrize("key", [b" size", b"\tsize", b"  size", b" GNU.sparse.realsize", b" path", b"\tpath"])
def test_a_pax_key_with_leading_whitespace_is_refused(tmp_path, area, key):
    archive = _seq(tmp_path / "a.tar", (b"x", _record(key, b"512")), member=_victim())
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


@pytest.mark.parametrize("kind", [b"x", b"g"])
def test_records_hidden_in_the_block_padding_are_refused(tmp_path, area, kind):
    payload = _record(b"comment", b"c")
    padded = payload + _record(b"path", b"renamed.txt")  # tarfile applies it, GNU tar does not
    padded += b"\0" * (512 - len(padded))
    archive = _tar(tmp_path / "a.tar", _tar_header(b"hdr", kind, len(payload)) + padded,
                   _tar_header(b"visible.txt", b"0", 1), _pad(b"x"), b"\0" * 1024, gz=False)
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_nul_padding_after_the_declared_size_is_still_fine(tmp_path, area):
    archive = _seq(tmp_path / "a.tar", G(), X(b"renamed.txt"))
    assert extract_archive(archive, area / "dest") == [Path("renamed.txt")]


def test_a_regular_member_named_like_a_directory_is_refused(tmp_path, area):
    archive = _tar(tmp_path / "a.tar", _tar_header(b"dir/", b"0", 5), _pad(b"hello"), b"\0" * 1024, gz=False)
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_replay_read_without_a_size_returns_the_whole_buffer():
    class Real:
        def read(self, size=-1):
            return b"REAL"

    for size in (-1, None):
        assert archive_module._Replay(b"abcdef", Real()).read(size) == b"abcdef"
    replay = archive_module._Replay(b"abcdef", Real())
    assert (replay.read(2), replay.read(-1), replay.read(3)) == (b"ab", b"cdef", b"REAL")


# -- zip central directory

def _zip_bytes(names, comment: bytes = b"", force_zip64: bool = False) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as zf:
        for name in names:
            if force_zip64:
                with zf.open(name, "w", force_zip64=True) as f:
                    f.write(b"x")
            else:
                zf.writestr(name, b"x")
        zf.comment = comment
    return buf.getvalue()


def _patch_eocd_counts(data: bytes, count: int) -> bytes:
    import struct
    at = data.rfind(b"PK\x05\x06")
    return data[:at + 8] + struct.pack("<HH", count, count) + data[at + 12:]


def test_zipfile_private_end_record_api_still_has_the_layout_we_rely_on(tmp_path):
    """The central directory walk uses zipfile._EndRecData and its _ECD_* indexes; fail loudly
    if another Python changes them."""
    data = _zip_bytes(["a", "b"], comment=b"hi")
    rec = zipfile._EndRecData(io.BytesIO(data))
    at = data.rfind(b"PK\x05\x06")
    assert rec[zipfile._ECD_ENTRIES_TOTAL] == 2
    assert rec[zipfile._ECD_LOCATION] == at
    assert rec[zipfile._ECD_SIZE] == at - data.find(b"PK\x01\x02")
    assert zipfile.stringCentralDir == b"PK\x01\x02"
    assert zipfile.sizeCentralDir == 46


@pytest.mark.slow
def test_central_directory_larger_than_the_cap_is_refused_before_zipfile_runs(tmp_path, area, monkeypatch):
    import time
    import tracemalloc
    path = tmp_path / "a.zip"
    path.write_bytes(_patch_eocd_counts(_zip_bytes([f"f{i}" for i in range(60_001)]), 1))  # declares 1

    def boom(*a, **k):
        raise AssertionError("ZipFile must not run")

    monkeypatch.setattr(archive_module.zipfile, "ZipFile", boom)
    tracemalloc.start()
    started = time.perf_counter()
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(path, area / "dest")
    elapsed = time.perf_counter() - started
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert elapsed < 1 and peak < 100 * 1024 * 1024
    assert not (area / "dest").exists()


def test_a_500000_entry_central_directory_is_refused_fast(tmp_path, area):
    import struct
    import time
    start = b"PK\x03\x04" + b"\0" * 26
    entry = b"PK\x01\x02" + b"\0" * 24 + struct.pack("<HHH", 1, 0, 0) + b"\0" * 12 + b"a"
    cd = entry * 500_000
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, len(cd), len(start), 0)
    path = tmp_path / "many.zip"
    path.write_bytes(start + cd + eocd)
    started = time.perf_counter()
    with pytest.raises(UnsafeArchive, match="archive limit exceeded"):
        extract_archive(path, area / "dest")
    assert time.perf_counter() - started < 1
    assert not (area / "dest").exists()


@pytest.mark.parametrize("declared", [0, 1])
def test_eocd_count_that_disagrees_with_the_directory_is_refused(tmp_path, area, declared):
    """Stated behaviour: refused (unreadable), not extracted with the wrong count."""
    path = tmp_path / "a.zip"
    path.write_bytes(_patch_eocd_counts(_zip_bytes(["a", "b", "c"]), declared))
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_a_bogus_zip64_locator_is_refused(tmp_path, area):
    import struct
    start = b"PK\x03\x04" + b"\0" * 26
    locator = struct.pack("<4sLQL", b"PK\x06\x07", 0, 12345, 1)
    eocd = struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    path = tmp_path / "a.zip"
    path.write_bytes(start + locator + eocd)
    with pytest.raises(UnsafeArchive):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()


def test_a_file_without_an_end_record_is_refused_closed(tmp_path, area):
    path = tmp_path / "a.zip"
    path.write_bytes(b"PK\x03\x04" + b"\0" * 100)
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(path, area / "dest")


@pytest.mark.parametrize("kwargs", [{}, {"comment": b"an archive comment"}, {"force_zip64": True},
                                    {"comment": b"c", "force_zip64": True}])
def test_ordinary_zips_still_extract(tmp_path, area, kwargs):
    path = tmp_path / "a.zip"
    path.write_bytes(_zip_bytes(["a.txt", "d/b.txt"], **kwargs))
    assert sorted(extract_archive(path, area / "dest")) == [Path("a.txt"), Path("d/b.txt")]


# ------------------------------------------------------------------ Task 12a-d

@pytest.mark.parametrize("kind", [b"x", b"X"])
@pytest.mark.parametrize("path, data", [(b"dir/", b"x" * 41), (b"dir/", b""), (b"a//", b"x" * 41)])
def test_a_pax_path_ending_in_a_slash_is_not_written_as_a_file(tmp_path, area, kind, path, data):
    member = _tar_header(b"sbom.json", b"0", len(data)) + _pad(data)
    archive = _seq(tmp_path / "a.tar", (kind, _record(b"path", path)), member=member)
    with pytest.raises(UnsafeArchive, match="archive member type not allowed"):
        extract_archive(archive, area / "dest")
    assert not (area / "dest").exists()


def test_an_ordinary_pax_path_still_extracts(tmp_path, area):
    member = _tar_header(b"x", b"0", 5) + _pad(b"hello")
    archive = _seq(tmp_path / "a.tar", (b"x", _record(b"path", b"sub/file.txt")), member=member)
    assert extract_archive(archive, area / "dest") == [Path("sub/file.txt")]
    assert (area / "dest" / "sub" / "file.txt").read_bytes() == b"hello"


def test_a_pax_key_containing_a_nul_is_refused():
    payload = _record(b"a\x00size", b"1")
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        archive_module._scan_pax(payload, len(payload), False)


# -- zip central directory guards (each test kills one mutant)

_BIG_ZIP = []


def _big_zip() -> bytes:
    if not _BIG_ZIP:
        _BIG_ZIP.append(_zip_bytes([f"f{i}" for i in range(60_001)]))
    return _BIG_ZIP[0]


class _ZipFileSpy:
    """Stands in for zipfile.ZipFile and records whether the walk let the archive through."""

    def __init__(self):
        self.calls = 0

    def __call__(self, *a, **k):
        self.calls += 1
        raise zipfile.BadZipFile


def _refused_before_zipfile(path, dest, monkeypatch, message):
    spy = _ZipFileSpy()
    monkeypatch.setattr(archive_module.zipfile, "ZipFile", spy)
    with pytest.raises(UnsafeArchive, match=message):
        extract_archive(path, dest)
    assert spy.calls == 0
    assert not dest.exists()


@pytest.mark.parametrize("size_cd", [16 * 1024 * 1024 + 1, 0xFFFFFFFF])
def test_central_directory_byte_cap_is_16_mib(tmp_path, area, monkeypatch, size_cd):
    import struct
    start = b"PK\x03\x04" + b"\0" * 26
    path = tmp_path / "a.zip"
    path.write_bytes(start + struct.pack("<4s4H2LH", b"PK\x05\x06", 0, 0, 1, 1, size_cd, 0, 0))
    _refused_before_zipfile(path, area / "dest", monkeypatch, "archive limit exceeded")


def test_a_real_60000_entry_directory_is_far_below_the_byte_cap():
    data = _big_zip()
    rec = zipfile._EndRecData(io.BytesIO(data))
    assert rec[zipfile._ECD_SIZE] < 16 * 1024 * 1024
    assert archive_module._check_central_directory(io.BytesIO(data), len(data), 60_001) == 60_001


def test_the_walk_uses_the_real_position_of_the_directory_not_the_stored_offset(tmp_path, area, monkeypatch):
    """A PK-prefixed file (so it is sniffed as zip) with a zip appended: the EOCD offset is
    relative to the appended zip; only location - size_cd finds the directory."""
    path = tmp_path / "a.zip"
    path.write_bytes(b"PK\x03\x04" + b"\0" * 100 + _big_zip())
    _refused_before_zipfile(path, area / "dest", monkeypatch, "archive limit exceeded")


def test_a_directory_whose_last_entry_overruns_its_declared_size_is_refused(tmp_path, area, monkeypatch):
    data = bytearray(_zip_bytes(["a"]))
    cd = data.find(b"PK\x01\x02")
    data[cd + 28] += 5  # file name length 1 -> 6: the entry now extends past size_cd
    path = tmp_path / "a.zip"
    path.write_bytes(bytes(data))
    _refused_before_zipfile(path, area / "dest", monkeypatch, "archive unreadable or unsupported")


def test_a_bad_central_entry_signature_mid_walk_is_refused(tmp_path, area, monkeypatch):
    data = bytearray(_zip_bytes(["a", "b"]))
    second = data.find(b"PK\x01\x02", data.find(b"PK\x01\x02") + 1)
    data[second:second + 4] = b"PK\x01\x03"
    path = tmp_path / "a.zip"
    path.write_bytes(bytes(data))
    _refused_before_zipfile(path, area / "dest", monkeypatch, "archive unreadable or unsupported")


def test_zipfile_and_the_walk_must_agree_on_the_entry_count(tmp_path, area, monkeypatch):
    path = tmp_path / "a.zip"
    path.write_bytes(_zip_bytes(["a", "b"]))
    monkeypatch.setattr(archive_module, "_check_central_directory", lambda *a: 5)
    with pytest.raises(UnsafeArchive, match="archive unreadable or unsupported"):
        extract_archive(path, area / "dest")
    assert not (area / "dest").exists()
