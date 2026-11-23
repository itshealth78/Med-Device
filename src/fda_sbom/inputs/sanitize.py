import re
from urllib.parse import quote, unquote

_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_SCP = re.compile(r"^[^@/\s]+@([^:/\s]+):(.*)$")


def _basename(path: str) -> str:
    return re.split(r"[?#]", path)[0].rstrip("/").rsplit("/", 1)[-1]


def _clean_token(tok: str) -> str:
    scheme = _SCHEME.match(tok)
    if scheme:
        # everything up to the last "@" is userinfo (or query text): drop it
        rest = tok[scheme.end():].rpartition("@")[2]
        host, slash, path = rest.partition("/")
        host = re.split(r"[?#]", host)[0]
        base = _basename(path) if slash else ""
        return f"{scheme.group(0)}{host}/.../{base}" if base else f"{scheme.group(0)}{host}"
    scp = _SCP.match(tok)
    if scp:
        return f"{scp.group(1)}:{_basename(scp.group(2))}"
    if len(tok) > 1 and "@" in tok:
        tok = tok.rpartition("@")[2]  # userinfo without a scheme
    tok = re.split(r"[?#]", tok)[0]
    return _basename(tok) if "/" in tok else tok


def safe_text(value: str, limit: int = 200) -> str:
    """Source text made safe to echo into a justification: control characters
    removed, whitespace collapsed, URL userinfo/query/fragment dropped (scheme,
    host and basename kept; plain paths reduce to the basename), then truncated."""
    printable = "".join(ch for ch in value if ch.isprintable() or ch.isspace())
    text = " ".join(_clean_token(t) for t in printable.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


_URL_QUALIFIERS = ("repository_url", "download_url", "vcs_url")


def is_url(value: str) -> bool:
    return bool(_SCHEME.match(value.strip()))


def safe_purl(identifier: str) -> str:
    """A purl/CPE with credentials and fetch locations removed. Type, namespace,
    name, version and benign qualifiers are kept verbatim; repository_url,
    download_url and vcs_url qualifiers are dropped, any other qualifier value
    that is a URL loses userinfo and query. An identifier whose own path is a
    URL is not an identifier at all and comes back empty."""
    value = identifier.strip()
    if not value.lower().startswith("pkg:"):
        return "" if is_url(value) else value  # CPEs carry no URLs
    head, hash_sep, subpath = value.partition("#")
    path, query_sep, query = head.partition("?")
    if "://" in unquote(path):
        return ""
    kept = []
    for part in query.split("&") if query_sep else []:
        key, _, val = part.partition("=")
        if key.lower() in _URL_QUALIFIERS:
            continue
        decoded = unquote(val)
        if is_url(decoded) or "@" in decoded:
            part = f"{key}={quote(safe_text(decoded), safe='')}"
        kept.append(part)
    return path + ("?" + "&".join(kept) if kept else "") + (hash_sep + subpath)
