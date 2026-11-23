import re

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
