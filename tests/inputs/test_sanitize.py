import time
from urllib.parse import quote

import pytest

from fda_sbom.inputs.sanitize import has_credentials, safe_identifier, safe_text, scrub

DIGEST = "sha256:" + "ab12" * 16


# free text: ordinary text stays unchanged

@pytest.mark.parametrize("text", [
    "Who?", "a@b.com", "<a@b.com>", "Contact: sales@acme.com", "Acme Corp. (see #1)",
    ">=1.0 #comment", "docs/readme.txt", "Acme, Inc.",
])
def test_safe_text_leaves_ordinary_free_text_unchanged(text):
    assert safe_text(text) == text


def test_safe_text_container_reference_with_digest_unchanged():
    ref = f"registry.local:5000/app@{DIGEST}"
    assert safe_text(ref, 2048) == ref


def test_has_credentials_short_hex_after_at_is_not_a_digest():
    assert has_credentials("registry.local:5000/app@sha256:abcd")


@pytest.mark.parametrize("text, expected", [
    ("x :pw@h.example y", "x h.example y"),
    ("x user:@h.example y", "x h.example y"),
    ("x user:p/w@h.example y", "x h.example y"),
    ("x user:p+w@h.example y", "x h.example y"),
    ("x TOKEN@github.com/org/repo y", "x github.com/org/repo y"),
    ("x host.example/path?token=x y", "x host.example/path y"),
    ("Acme user:pw@h.example/x?token=abc ok", "Acme h.example/x ok"),
    ("see https://user:pw@h.example/a/b?token=1#f", "see https://h.example/.../b"),
])
def test_safe_text_scrubs_credential_shapes(text, expected):
    assert safe_text(text) == expected


@pytest.mark.parametrize("text", ["u:pw,@h.example", "user:pw;x@h.example",
                                  "<user:pw@h.example>", "(user:pw@h.example)"])
def test_safe_text_delimiters_do_not_hide_credentials(text):
    assert "pw" not in safe_text(text) and "user:" not in safe_text(text)


@pytest.mark.parametrize("text", ["x@user:secret@h", "a@user:pw@h", "a:b@c:d@e"])
def test_safe_text_second_credential_exposed_by_rewrite_is_scrubbed(text):
    out = safe_text(text)
    assert not has_credentials(out)
    assert "secret" not in out and "pw" not in out and "c:d" not in out


# X1: scrubbing happens before truncation

def test_scrub_credential_straddling_old_cut_does_not_leak():
    out = safe_text("a" + " " * 2030 + "https://user:password@h/x")
    assert "pass" not in out and "user" not in out


def test_scrub_bare_credential_straddling_old_cut_does_not_leak():
    out = safe_text("a" + " " * 2035 + "user:password@host")
    assert "pass" not in out and "user" not in out


def test_scrub_credential_after_long_text_is_gone_entirely():
    out = safe_text("w " * 3000 + "user:password@host")
    assert "pass" not in out and "user" not in out


def test_scrub_truncates_at_token_boundary_with_ellipsis():
    out, altered = scrub("word " * 100, 20)
    assert out == "word word word\u2026"
    assert altered


def test_scrub_single_huge_token_becomes_just_an_ellipsis():
    assert scrub("a" * 5000)[0] == "\u2026"


def test_scrub_whitespace_collapse_alone_is_not_an_alteration():
    assert scrub("Acme   Inc.\n") == ("Acme Inc.", False)


def test_scrub_credential_removal_is_an_alteration():
    assert scrub("Acme user:pw@h.example")[1] is True


def test_scrub_control_character_removal_is_an_alteration():
    assert scrub("Ac\x07me") == ("Acme", True)


def test_scrub_is_linear_on_colon_heavy_input():
    start = time.monotonic()
    scrub("a:" * 200000)
    assert time.monotonic() - start < 1.0


# identifiers: allow-list

BENIGN = [
    "pkg:npm/%40types/node@1.2.3",
    "pkg:npm/lodash@4.17.21",
    "pkg:maven/org.apache/commons-lang3@3.12.0?type=jar",
    "pkg:generic/openssl@3.0.13",
    "pkg:deb/debian/curl@1:7.88?arch=amd64&distro=bookworm",
    "pkg:deb/debian/curl@1:7.68.0-1ubuntu2.7?arch=amd64",
    "pkg:golang/github.com/gorilla/mux@v1.8.0",
    "pkg:golang/example.com/x@v1#sub/dir",
    "pkg:pypi/requests@2.31.0",
    "pkg:cargo/serde@1.0.190",
    "pkg:nuget/Newtonsoft.Json@13.0.3",
    "pkg:gem/rails@7.0.4",
    "pkg:rpm/fedora/curl@7.50.3-1.fc25?arch=i386&distro=fedora-25",
    "pkg:composer/laravel/framework@5.5.0",
    "pkg:github/package-url/purl-spec@244fd47e07d1004",
    "pkg:apk/alpine/busybox@1.36.1-r0?arch=x86_64",
    f"pkg:docker/library/ubuntu@{DIGEST}",
    "pkg:hex/phoenix@1.7.0",
    "pkg:pypi/flask",
    "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*",
    "cpe:/a:openssl:openssl:3.0.13",
]


@pytest.mark.parametrize("identifier", BENIGN)
def test_safe_identifier_valid_identifiers_byte_identical(identifier):
    assert safe_identifier(identifier) == identifier


@pytest.mark.parametrize("identifier", [
    "pkg:generic/a:b/c@1",                # raw : in the namespace
    "pkg:generic/a:b@1",                  # raw : in the name
    "pkg:generic/user:pw@h/a@1",
    "pkg:generic/:pw@h/a@1",
    "pkg:generic/user:@h/a@1",
    "pkg:generic/user:p/w@h/a@1",
    "pkg:generic/u:pw,@h/a@1",            # delimiter before the @
    "pkg:generic/user:pw;x@h/a@1",
    "pkg:generic/a://b@1",                # URL in the path
    "pkg:generic/a%3A%2F%2Fb@1",          # encoded URL in the path
    "pkg:/a@1",                           # empty type
    "pkg:Gen!/a@1",                       # odd type
    "pkg:generic",                        # no name
    "pkg:generic/a@",                     # empty version
    "pkg:generic/a@1@2",                  # second @
    "pkg:generic/a@1/b",                  # version with a path
    "PKG:generic/a@1",
    "https://user:pw@h.example/x",
    "cpe:2.3:a:v:p:1.0:http://u:pw@h/x",
    "cpe:2.3:a:x:user:pw@h:1",
    "cpe:2.3:a:openssl:openssl",          # wrong field count
    "cpe:2.3:a:x:y:z:*:*:*:*:*:user%3Apw%40h",
    "pkg:generic/" + "a:" * 20000,
])
def test_safe_identifier_rejects_outside_the_grammar(identifier):
    assert safe_identifier(identifier) == ""


@pytest.mark.parametrize("query", [
    "token=abc", "apikey=abc", "access_token=abc", "API_KEY=abc", "x-auth=abc",
    "password=abc", "secret=abc", "credential=abc",
    "x=TOKEN@github.com/org/r",
    "x=h/x%3Faccess_token%3Dabc",
    "x=h%2Fx%253Faccess_token%253Dabc",
    "x=https%253A%252F%252Fuser%253Apw%2540h",
    "repository%5Furl=https://u:pw@h",
    "repository_url=https://u:pw@h", "download_url=x", "vcs_url=x",
    "novalue", "x=a b",
])
def test_safe_identifier_drops_tainted_qualifier_keeps_base(query):
    assert safe_identifier("pkg:generic/a@1?" + query) == "pkg:generic/a@1"


def test_safe_identifier_keeps_clean_qualifiers_beside_a_dropped_one():
    assert safe_identifier("pkg:generic/a@1?type=jar&token=abc") == "pkg:generic/a@1?type=jar"


@pytest.mark.parametrize("levels", [6, 7])
def test_safe_identifier_encoding_nested_beyond_the_decode_bound_is_dropped(levels):
    nested = "x y"  # the space makes every level change the text
    for _ in range(levels):
        nested = quote(nested, safe="")
    assert safe_identifier("pkg:generic/a@1?x=" + nested) == "pkg:generic/a@1"


@pytest.mark.parametrize("subpath", ["sub/https://u:pw@h/x?token=1", "user:pw@h", "a%3A%2F%2Fb"])
def test_safe_identifier_drops_tainted_subpath_keeps_base(subpath):
    assert safe_identifier("pkg:generic/a@1#" + subpath) == "pkg:generic/a@1"


def test_safe_identifier_text_after_hash_is_subpath_even_with_query_text():
    assert safe_identifier("pkg:generic/a@1#frag?repository_url=https://u:pw@h/") == "pkg:generic/a@1"


# C1: raw (unencoded) npm scope

def test_safe_identifier_keeps_raw_npm_scope_byte_identical():
    assert safe_identifier("pkg:npm/@types/node@20.1.0") == "pkg:npm/@types/node@20.1.0"


@pytest.mark.parametrize("identifier", [
    "pkg:npm/@types/node@@1",             # second @ after the scope
    "pkg:npm/foo@bar@1",
    "pkg:generic/@x/y@1",                 # leading @ outside npm
])
def test_safe_identifier_still_rejects_other_at_signs(identifier):
    assert safe_identifier(identifier) == ""


# C2: credential split across purl name and version

@pytest.mark.parametrize("identifier", [
    "pkg:generic/user%3Apw@host.com",
    "pkg:generic/user%3Apw%40host.com@1",
])
def test_safe_identifier_credential_split_across_purl_name_and_version_dropped(identifier):
    assert safe_identifier(identifier) == ""


# C3: credential split across CPE fields

@pytest.mark.parametrize("identifier", [
    "cpe:2.3:a:user:pw%40evil.com:*:*:*:*:*:*:*:*",
    "cpe:/a:user:pw%40h",
    "cpe:2.3:a:user\\:pw%40evil.com:x:-:-:-:-:-:-:-",
])
def test_safe_identifier_credential_split_across_cpe_fields_dropped(identifier):
    assert safe_identifier(identifier) == ""


@pytest.mark.parametrize("identifier", [
    "cpe:2.3:a:vendor:prod:1.0:*:*:*:*:*:*:*",
    "cpe:/a:vendor:prod:1.0",
])
def test_safe_identifier_benign_cpe_kept(identifier):
    assert safe_identifier(identifier) == identifier
