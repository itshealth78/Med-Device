import re
from urllib.parse import unquote

MAX_INPUT = 2048  # identifiers and names longer than this are dropped, not scrubbed

_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_SCP = re.compile(r"^[^@/\s]+@([^:/\s]+):(.+)$")
_DIGEST = re.compile(r"^(sha(1|224|256|384|512)|md5|blake2[bs]?|blake3):[0-9a-f]{16,}$", re.IGNORECASE)


# ---------------------------------------------------------------- free text
# Deny-heuristics for supplier/license/version/name/justification text. Identifiers
# use the allow-list further down instead.

def has_credentials(text: str) -> bool:
    """True when some "@" is preceded by userinfo containing ":" (user:pw@host,
    :pw@host, user:@host, user:p/w@host, u:pw,@h). One linear pass, no backtracking.
    Userinfo reaches back to the start of the whitespace-separated token or to an
    earlier "@". An "@" followed by a digest (app@sha256:<hex>) is not userinfo."""
    if "@" not in text:
        return False
    for token in text.split():
        if "@" not in token:
            continue
        colon = False
        for i, ch in enumerate(token):
            if ch == "@":
                if colon and not _DIGEST.match(token[i + 1:]):
                    return True
                colon = False
            elif ch == ":":
                colon = True
    return False


def _hostlike(text: str) -> bool:
    return ("." in text and any(c.isalpha() for c in text)
            and all(c.isalnum() or c in ".-:" for c in text))


def _token_userinfo(tok: str) -> bool:
    """TOKEN@host.example/path: userinfo without a password in front of host and path."""
    at = tok.find("@")
    if at <= 0:
        return False
    host, slash, _ = tok[at + 1:].partition("/")
    return bool(slash) and "/" not in tok[:at] and "." not in tok[:at] and _hostlike(host)


def _cut_query(tok: str) -> str:
    # "?"/"#" followed by key=value on a token that looks like a path or host
    cuts = [i for i in (tok.find("?"), tok.find("#")) if i > 0]
    if not cuts:
        return tok
    i = min(cuts)
    head, tail = tok[:i], tok[i + 1:]
    return head if "=" in tail and ("/" in head or _hostlike(head)) else tok


def _basename(path: str) -> str:
    return re.split(r"[?#]", path)[0].rstrip("/").rsplit("/", 1)[-1]


def _clean_once(tok: str) -> str:
    # only URL-shaped or credential-shaped tokens are rewritten; other free text is untouched
    scheme = _SCHEME.match(tok)
    if scheme or "://" in tok:
        prefix = scheme.group(0) if scheme else ""
        # everything up to the last "@" is userinfo (or query text): drop it
        rest = tok[len(prefix):] if scheme else tok
        rest = rest.rpartition("@")[2]
        if not scheme:
            return re.split(r"[?#]", rest.split("://")[-1])[0]
        host, slash, path = rest.partition("/")
        host = re.split(r"[?#]", host)[0]
        base = _basename(path) if slash else ""
        return f"{prefix}{host}/.../{base}" if base else f"{prefix}{host}"
    if has_credentials(tok):
        return _cut_query(tok.rpartition("@")[2])
    scp = _SCP.match(tok)
    if scp:
        return f"{scp.group(1)}:{_basename(scp.group(2))}"
    if _token_userinfo(tok):
        return _cut_query(tok.partition("@")[2])
    return _cut_query(tok)


def _clean_token(tok: str) -> str:
    # re-check after every transformation: a rewrite can expose a second credential
    for _ in range(5):
        cleaned = _clean_once(tok)
        if cleaned == tok:
            break
        tok = cleaned
    return "" if has_credentials(tok) else tok


def scrub(value: str, limit: int = 200) -> tuple[str, bool]:
    """Source text made safe to echo into a justification or free-text field, and
    whether it was altered by anything beyond whitespace collapse. The FULL input
    is scrubbed first (linear time); only then is the result truncated, at a
    whitespace boundary with the partial final token dropped, plus an ellipsis.
    Control characters are removed, URL-shaped tokens keep scheme, host and
    basename, credential-shaped tokens lose their userinfo (or are dropped)."""
    printable = value if value.isprintable() else "".join(
        ch for ch in value if ch.isprintable() or ch.isspace())
    parts: list[str] = []
    size = 0
    for tok in printable.split():
        cleaned = _clean_token(tok)
        if cleaned:
            parts.append(cleaned)
            size += len(cleaned) + 1
            if size - 1 > limit:  # the cleaned prefix already overflows; the rest is cut anyway
                break
    text = " ".join(parts)
    if len(text) > limit:
        head = text[: limit - 1]
        text = (head.rsplit(" ", 1)[0] if " " in head else "") + "…"
    return text, text != " ".join(value.split())


def safe_text(value: str, limit: int = 200) -> str:
    return scrub(value, limit)[0]


def is_url(value: str) -> bool:
    return bool(_SCHEME.match(value.strip()))


# -------------------------------------------------------------- identifiers
# purl/CPE are accepted only when they fully match a strict grammar; anything else is
# dropped (the caller flags it). A returned value that differs from the input means
# something was dropped.

_PURL_TYPE = re.compile(r"[a-z][a-z0-9.+-]*")
_PURL_SEGMENT = re.compile(r"[A-Za-z0-9._~%+-]+")
_PURL_VERSION = re.compile(r"[A-Za-z0-9._~%+!:-]+")
_QUAL_KEY = re.compile(r"[a-z0-9._-]+")
_QUAL_VALUE = re.compile(r"[A-Za-z0-9._~%+,:-]*")
_SECRET_KEYS = ("repository_url", "download_url", "vcs_url", "token", "apikey", "api_key",
                "api-key", "access_key", "access-key", "password", "passwd", "secret",
                "auth", "credential")
_CPE_FIELD = re.compile(r"[A-Za-z0-9._~%*?!+\\-]*")


def _decode(value: str) -> tuple[str, bool]:
    """Percent-decode to a fixed point; the flag is False when 5 rounds still change it."""
    for _ in range(5):
        decoded = unquote(value)
        if decoded == value:
            return value, True
        value = decoded
    return value, unquote(value) == value


def _clean_decoded(value: str, *, strict: bool = False) -> bool:
    """The fully decoded text hides no URL or credential. strict (qualifier values)
    additionally rejects path/query/userinfo punctuation."""
    decoded, settled = _decode(value)
    if not settled or "://" in decoded or has_credentials(decoded):
        return False
    return not (strict and any(c in decoded for c in "/?=&@#\\"))


def _valid_segments(text: str) -> bool:
    return all(_PURL_SEGMENT.fullmatch(s) for s in text.split("/")) and _clean_decoded(text)


def _safe_purl(value: str) -> str:
    head, hash_sep, subpath = value.partition("#")  # all text after the first "#" is subpath
    path, query_sep, query = head.partition("?")
    ptype, slash, rest = path[4:].partition("/")
    # an unencoded npm scope (@types/node) is common; validate it in its encoded form
    check = "%40" + rest[1:] if ptype == "npm" and rest.startswith("@") else rest
    if not _PURL_TYPE.fullmatch(ptype) or not slash or check.count("@") > 1:
        return ""
    if not _clean_decoded(check):  # a credential can be split across name and version
        return ""
    name_part, at, version = check.partition("@")
    if not _valid_segments(name_part):
        return ""
    if at and not (_PURL_VERSION.fullmatch(version) and _clean_decoded(version)):
        return ""
    dropped = False
    kept = []
    for part in query.split("&") if query_sep else []:
        key, eq, val = part.partition("=")
        key_l = key.lower()
        if (eq and _QUAL_KEY.fullmatch(key_l) and _QUAL_VALUE.fullmatch(val)
                and not any(k in key_l for k in _SECRET_KEYS)
                and _clean_decoded(val, strict=True)):
            kept.append(part)
        else:
            dropped = True
    if hash_sep and not _valid_segments(subpath):
        hash_sep, subpath, dropped = "", "", True
    if not dropped:
        return value
    return path + ("?" + "&".join(kept) if kept else "") + hash_sep + subpath


def _safe_cpe(value: str) -> str:
    if value.startswith("cpe:2.3:"):
        fields = value[8:].split(":")
        ok = len(fields) == 11
    elif value.startswith("cpe:/"):
        fields = value[5:].split(":")
        ok = 1 <= len(fields) <= 7
    else:
        return ""
    ok = ok and all(_CPE_FIELD.fullmatch(f) and _clean_decoded(f) for f in fields)
    ok = ok and _clean_decoded(value[8:] if value.startswith("cpe:2.3:") else value[5:])  # split across fields
    return value if ok else ""


def safe_identifier(identifier: str) -> str:
    """The purl or CPE if it fully matches the allow-list grammar, else "". A valid
    base purl with a tainted qualifier or subpath keeps only the base and its clean
    parts. Credentials, fetch locations (repository_url/download_url/vcs_url) and
    secret-named qualifiers never survive; a clean identifier is returned
    byte-identical."""
    value = identifier.strip()
    if len(value) > MAX_INPUT:
        return ""
    if value.startswith("pkg:"):
        return _safe_purl(value)
    return _safe_cpe(value)
