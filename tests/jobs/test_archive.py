import gzip
import io
import os
import stat
import tarfile
import warnings
import zipfile
from pathlib import Path

import pytest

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

def _tar_header(name: bytes, typeflag: bytes, size: int) -> bytes:
    block = bytearray(512)
    block[0:len(name)] = name
    block[100:108] = b"0000644\0"
    block[124:136] = b"%011o\0" % size
    block[136:148] = b"00000000000\0"
    block[156:157] = typeflag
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


def test_a_million_dot_entries_are_counted_against_max_files(tmp_path, area):
    block = _tar_header(b"./", b"5", 0)
    archive = _write_tgz(tmp_path / "a.tgz", (block * 1000 for _ in range(1000)))
    error, elapsed, peak = _bounded(archive, area / "dest")
    assert str(error) == "archive limit exceeded"
    assert elapsed < 5
    assert peak < 200 * 1024 * 1024
    assert not (area / "dest").exists()


def test_repeated_dot_entry_counts_like_any_other_entry(tmp_path, area):
    reject(tmp_path, area, "tar", [("dir", "./")] * 4, max_files=3)
    assert len(extract(tmp_path, area, "tar", [("dir", "./")] * 3 + [], max_files=3)) == 0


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
