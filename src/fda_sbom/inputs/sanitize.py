import re
from urllib.parse import unquote

_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_SCP = re.compile(r"^[^@/\s]+@([^:/\s]+):(.+)$")
_CRED_TOKEN = re.compile(r"^[^@\s/]+:[^@\s]+@")  # scheme-less user:password@host
_CRED = re.compile(r"[^@\s/]+:[^@\s/]*@")  # credential-shaped userinfo anywhere
_URL_QUALIFIERS = ("repository_url", "download_url", "vcs_url")


def _basename(path: str) -> str:
    return re.split(r"[?#]", path)[0].rstrip("/").rsplit("/", 1)[-1]


def _clean_token(tok: str) -> str:
    # only URL-shaped tokens are rewritten; other free text passes through untouched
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
    if _CRED_TOKEN.match(tok):
        return re.split(r"[?#]", tok.rpartition("@")[2])[0]
    return tok


def safe_text(value: str, limit: int = 200) -> str:
    """Source text made safe to echo into a justification or free-text field:
    control characters removed, whitespace collapsed, URL-shaped tokens reduced
    to scheme, host and basename without userinfo/query/fragment, then truncated.
    Other text is left as written."""
    printable = "".join(ch for ch in value if ch.isprintable() or ch.isspace())
    text = " ".join(_clean_token(t) for t in printable.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def is_url(value: str) -> bool:
    return bool(_SCHEME.match(value.strip()))


def _decode(value: str) -> str:
    # percent-decode to a fixed point so double encoding cannot hide text
    for _ in range(5):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


def _tainted(value: str) -> bool:
    decoded = _decode(value)
    return "://" in decoded or bool(_CRED.search(decoded))


def safe_purl(identifier: str) -> str:
    """A purl/CPE with credentials and fetch locations removed, preferring to drop
    over rewriting. A tainted namespace/name/version (or any tainted non-purl
    identifier) drops the whole identifier (empty string); a tainted qualifier or
    subpath, and the repository_url/download_url/vcs_url qualifiers, are dropped
    alone. An untouched identifier is returned byte-identical, so a changed return
    value means something was dropped."""
    value = identifier.strip()
    if not value.lower().startswith("pkg:"):
        return "" if _tainted(value) else value
    head, hash_sep, subpath = value.partition("#")  # all text after the first "#" is subpath
    path, query_sep, query = head.partition("?")
    if _tainted(path):
        return ""
    dropped = False
    kept = []
    for part in query.split("&") if query_sep else []:
        key = part.partition("=")[0]
        if _decode(key).lower() in _URL_QUALIFIERS or _tainted(part):
            dropped = True
            continue
        kept.append(part)
    if hash_sep and _tainted(subpath):
        hash_sep, subpath, dropped = "", "", True
    if not dropped:
        return value
    return path + ("?" + "&".join(kept) if kept else "") + hash_sep + subpath
