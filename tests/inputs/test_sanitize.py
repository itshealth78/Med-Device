import pytest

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
