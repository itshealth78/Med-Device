import pytest
from urllib.parse import quote

from fda_sbom.inputs.sanitize import safe_purl, safe_text


@pytest.mark.parametrize("text", ["Who?", "a@b.com", "Acme, Inc. <a@b.com>", ">=1.0 #comment",
                                  "Acme Corp. (see #1)", "docs/readme.txt"])
def test_safe_text_leaves_ordinary_free_text_unchanged(text):
    assert safe_text(text) == text


def test_safe_text_scrubs_credentialed_token_inside_free_text():
    assert safe_text("Acme user:pw@h.example/x?token=abc ok") == "Acme h.example/x ok"


def test_safe_text_scrubs_credentialed_url_inside_free_text():
    assert safe_text("see https://user:pw@h.example/a/b?token=1#f") == "see https://h.example/.../b"


@pytest.mark.parametrize("purl", [
    "pkg:npm/%40types/node@1.2.3",
    "pkg:maven/org.a/core@1?type=jar",
    "pkg:generic/openssl@3.0.13",
    "pkg:deb/debian/curl@1:7.88?arch=amd64&distro=bookworm",
    "pkg:golang/example.com/x@v1#sub/dir",
    "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
])
def test_safe_purl_leaves_benign_identifiers_byte_identical(purl):
    assert safe_purl(purl) == purl


@pytest.mark.parametrize("purl, expected", [
    ("pkg:generic/user:pw@h/a@1", ""),
    ("pkg:generic/a@1#sub/https://u:pw@h/x?token=1", "pkg:generic/a@1"),
    ("pkg:generic/a@1?u:pw@h", "pkg:generic/a@1"),
    ("pkg:generic/a@1#frag?repository_url=https://u:pw@h/", "pkg:generic/a@1"),
    ("cpe:2.3:a:v:p:1.0:http://u:pw@h/x", ""),
    ("cpe:2.3:a:x:user:pw@h:1", ""),
    ("pkg:generic/a@1?repository%5Furl=https://u:pw@h", "pkg:generic/a@1"),
    ("pkg:generic/a@1?type=jar&mirror=https%253A%252F%252Fu%253Apw%2540h", "pkg:generic/a@1?type=jar"),
    ("pkg:generic/a@1?type=jar&download_url=x", "pkg:generic/a@1?type=jar"),
])
def test_safe_purl_drops_tainted_parts(purl, expected):
    assert safe_purl(purl) == expected


@pytest.mark.parametrize("text", ["a@b.com", "<a@b.com>", "Contact: sales@acme.com",
                                  "Who?", "Acme Corp. (see #1)", ">=1.0 #comment"])
def test_safe_text_ordinary_tokens_unchanged_after_hardening(text):
    assert safe_text(text) == text


@pytest.mark.parametrize("text, expected", [
    ("x :pw@h.example y", "x h.example y"),
    ("x user:@h.example y", "x h.example y"),
    ("x user:p/w@h.example y", "x h.example y"),
    ("x user:p+w@h.example y", "x h.example y"),
    ("x TOKEN@github.com/org/repo y", "x github.com/org/repo y"),
    ("x host.example/path?token=x y", "x host.example/path y"),
])
def test_safe_text_scrubs_credential_shapes(text, expected):
    assert safe_text(text) == expected


@pytest.mark.parametrize("purl", [
    "pkg:generic/:pw@h/a@1",
    "pkg:generic/user:p/w@h/a@1",
    "pkg:generic/user:p+w@h/a@1",
    "pkg:generic/user:@h/a@1",
    "pkg:generic/a@1?x=u%252525252525253Apw%252525252525252540h",
])
def test_safe_purl_drops_more_credential_shapes(purl):
    assert safe_purl(purl) in ("", "pkg:generic/a@1")
    assert "pw" not in safe_purl(purl)


@pytest.mark.parametrize("levels, expected", [(6, "pkg:generic/a@1"), (7, "pkg:generic/a@1")])
def test_safe_purl_encoding_nested_beyond_the_decode_bound_is_dropped(levels, expected):
    nested = "x y"  # the space makes every level change the text
    for _ in range(levels):
        nested = quote(nested, safe="")
    assert safe_purl("pkg:generic/a@1?x=" + nested) == expected


def test_safe_purl_oversized_identifier_dropped():
    assert safe_purl("pkg:generic/" + "a:" * 20000) == ""


def test_safe_text_oversized_input_truncated_with_ellipsis():
    out = safe_text("a:" * 20000)
    assert len(out) == 200 and out.endswith("…")
