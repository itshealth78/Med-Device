# Source-text sanitization

SBOM and manifest input is untrusted and may carry credentials. `src/fda_sbom/inputs/sanitize.py`
scrubs source text before it reaches a component name, justification, producer, license, version,
hash or identifier:

- URL-shaped tokens keep scheme, host and basename; userinfo, query and fragment are removed.
- purls and CPEs are dropped rather than rewritten when any part carries a URL or credential-shaped
  userinfo (after percent-decoding to a fixed point). Every drop sets `unknown_fields["identifiers"]`.
- Input longer than 2048 characters is not scrubbed: identifiers and names are dropped with a flag,
  free text is truncated with an ellipsis.
- Detection is linear time (no backtracking regexes on untrusted text).

## Inherent limits

These cannot be detected and may pass through unchanged:

- Bare secret tokens with no userinfo or URL shape (for example `ghp_...`, `AKIA...`).
- Fullwidth or look-alike characters such as `＠` in place of `@`.
- Credentials split across whitespace (`user: pw @ host`).
- Free text containing `name:text@host` shapes (including a purl embedded in prose) is treated as
  credential-shaped and reduced to the host part.
