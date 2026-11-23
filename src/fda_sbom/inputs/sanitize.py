import re
from urllib.parse import unquote

MAX_INPUT = 2048  # longer source text is never scrubbed: it is dropped or truncated instead

_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_SCP = re.compile(r"^[^@/\s]+@([^:/\s]+):(.+)$")
_URL_QUALIFIERS = ("repository_url", "download_url", "vcs_url")
_DELIMS = frozenset("<(\"',;")


def has_credentials(text: str) -> bool:
    """True when some "@" is preceded by userinfo containing ":" (user:pw@host,
    :pw@host, user:@host, user:p/w@host). One linear pass, no backtracking. Userinfo
    reaches back to the start of the whitespace-separated token or to a delimiter
    such as "<" or "(" or an earlier "@"."""
    for token in text.split():
        colon = False
        for ch in token:
            if ch == "@":
                if colon:
                    return True
                colon = False
            elif ch in _DELIMS:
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


def _clean_token(tok: str) -> str:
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
    scp = _SCP.match(tok)
    if scp:
        return f"{scp.group(1)}:{_basename(scp.group(2))}"
    if has_credentials(tok):
        return _cut_query(tok.rpartition("@")[2]) if "@" in tok else tok
    if _token_userinfo(tok):
        return _cut_query(tok.partition("@")[2])
    return _cut_query(tok)


def safe_text(value: str, limit: int = 200) -> str:
    """Source text made safe to echo into a justification or free-text field:
    control characters removed, whitespace collapsed, URL-shaped tokens reduced
    to scheme, host and basename without userinfo/query/fragment, then truncated.
    Other text is left as written."""
    printable = "".join(ch for ch in value[:MAX_INPUT] if ch.isprintable() or ch.isspace())
    text = " ".join(_clean_token(t) for t in printable.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def is_url(value: str) -> bool:
    return bool(_SCHEME.match(value.strip()))


def _decode(value: str) -> tuple[str, bool]:
    """Percent-decode to a fixed point; the flag is False when 5 rounds still change it."""
    for _ in range(5):
        decoded = unquote(value)
        if decoded == value:
            return value, True
        value = decoded
    return value, unquote(value) == value


def _tainted(value: str) -> bool:
    decoded, settled = _decode(value)
    return not settled or "://" in decoded or has_credentials(decoded)


def safe_purl(identifier: str) -> str:
    """A purl/CPE with credentials and fetch locations removed, preferring to drop
    over rewriting. A tainted namespace/name/version (or any tainted non-purl
    identifier) drops the whole identifier (empty string); a tainted qualifier or
    subpath, and the repository_url/download_url/vcs_url qualifiers, are dropped
    alone. An untouched identifier is returned byte-identical, so a changed return
    value means something was dropped."""
    value = identifier.strip()
    if len(value) > MAX_INPUT:
        return ""
    if not value.lower().startswith("pkg:"):
        return "" if _tainted(value) else value
    head, hash_sep, subpath = value.partition("#")  # all text after the first "#" is subpath
    path, query_sep, query = head.partition("?")
    # the type ("pkg:npm") is not part of the userinfo check: "pkg:npm/foo@1" is benign
    if _tainted(path[4:].partition("/")[2]) or _tainted(path[4:].partition("/")[0]):
        return ""
    dropped = False
    kept = []
    for part in query.split("&") if query_sep else []:
        key = part.partition("=")[0]
        if _decode(key)[0].lower() in _URL_QUALIFIERS or _tainted(part):
            dropped = True
            continue
        kept.append(part)
    if hash_sep and _tainted(subpath):
        hash_sep, subpath, dropped = "", "", True
    if not dropped:
        return value
    return path + ("?" + "&".join(kept) if kept else "") + hash_sep + subpath
