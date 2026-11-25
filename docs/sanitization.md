# Source-text sanitization

SBOM and manifest input is untrusted and may carry credentials. `src/fda_sbom/inputs/sanitize.py`
keeps source text from reaching a component unscrubbed. Two different mechanisms are used.

## Identifiers (purl, CPE): allow-list

An identifier is accepted only if it fully matches a strict grammar and is then stored
byte-identical. Anything else is dropped and `unknown_fields["identifiers"]` is set.

- purl: `pkg:` + lowercase type + namespace/name segments of `[A-Za-z0-9._~%+-]` (percent-encoding
  allowed), one `@` only as the version separator (the leading `@` of an npm scope is the exception, see
  below), version of
  `[A-Za-z0-9._~%+!:-]` (deb epochs and `sha256:` digests are valid). Qualifier keys are
  `[a-z0-9._-]`; values are `[A-Za-z0-9._~%+,:-]`. `repository_url`, `download_url`, `vcs_url` and
  keys containing token, apikey, api_key, access_key, password, passwd, secret, auth or credential
  are dropped. A tainted qualifier or subpath is dropped alone and the valid base purl kept.
- Every percent-decoded form (fixed point, at most 5 rounds; an unsettled value is dropped) must
  also be free of `://`, credential-shaped userinfo and, for qualifier values, `/ ? = & @ #`.
- CPE: `cpe:2.3:` plus exactly 11 fields, or the `cpe:/` form, with the CPE character set.
- Identifiers over 2048 characters are dropped without scrubbing.

An unencoded npm scope (`pkg:npm/@types/node@1`) is common in real SBOMs and is accepted: it is validated in
its `%40` form and stored byte-identical as written (`pkg:npm/@types/node@1`). A leading `@` in any other
purl type (`pkg:pypi/@x@1`) is still outside the grammar and is dropped (flagged), as is a second `@` after
the scope.

## Free text (name, supplier, license, version, justifications): deny-heuristics

`scrub()` runs in linear time over the whole input first, then truncates the result at a
whitespace boundary (partial final token dropped) with an ellipsis. URL-shaped tokens keep scheme,
host and basename; userinfo, query and fragment go. Credential-shaped tokens (`user:pw@host`,
`:pw@host`, `user:@host`, `TOKEN@host.example/path`, `host/path?token=x`) lose the credential, or
are dropped if a credential remains after up to 5 rewrite passes. A digest after `@`
(`app@sha256:<hex>`) is not a credential. A name that scrubs to nothing becomes the
`unnamed-<stem>-<index>` placeholder.

Whenever a name, supplier, license or version is altered by more than whitespace collapse,
`unknown_fields["<field>_redacted"]` is set. Hash values are validated (known algorithm, hex or
base64 value), never scrubbed; an invalid hash is skipped and `unknown_fields["hashes"]` is set.

## Inherent limits

These cannot be detected and may pass through unchanged:

- Bare secret tokens with no userinfo or URL shape (for example `ghp_...`, `AKIA...`).
- Fullwidth or look-alike characters such as `＠` in place of `@`.
- Credentials split across whitespace (`user: pw @ host`).
- Free text with a `word:text@host` shape (for example `Contact:sales@acme.com`, or a purl written
  into prose) is treated as credential-shaped and reduced to the host part, with the redaction flag.

## Customer review text

Review edits and gap justifications (`src/fda_sbom/jobs/review.py`) go through the same `scrub()`; an
edited name, version or supplier that is altered sets `unknown_fields["<field>_redacted"]` exactly as
pipeline text does. Identifiers go through `safe_identifier()` and a rejected one raises instead of being
dropped. Nothing the customer typed appears in an exception message or a warning: counts only.
