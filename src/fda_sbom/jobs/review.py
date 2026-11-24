import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from types import MappingProxyType
from typing import Any, get_args

from fda_sbom.gaps import CUSTOMER_CONFIRMATION, CUSTOMER_EDIT, Gap, GapKind
from fda_sbom.inputs.sanitize import MAX_INPUT, safe_identifier, scrub
from fda_sbom.jobs import store as store_module
from fda_sbom.jobs.errors import JobError, JobLocked
from fda_sbom.jobs.store import JobStore
from fda_sbom.model import Component, Confidence, Origin, Provenance, Reason, SupportLevel, UnknownInfo

# The customer's review decisions (confirmations, edits, gap justifications) live in review.json,
# beside result.json and never inside it. Every action is one read-modify-write under the store's
# write lock. The overlay is keyed by the component id the merge assigned: an edit never changes
# an id. No customer-controlled text (justification, edit value, id, field name) ever reaches an
# exception message or a warning: constant text and counts only.

# The 5 MiB review.json cap (store.MAX_OVERLAY_BYTES) binds before this entry cap for text-heavy
# edits (about 2,500 mitigations of 2,000 characters); both refuse with the same constant error.
MAX_ENTRIES = 20_000  # confirmations + edited fields + resolutions per job
MAX_JUSTIFICATION = 2000  # gap justifications and mitigation text
MAX_VALUE = 500  # every other edited string
MAX_LIST = 20  # identifiers, licenses, device functions per component
MAX_COMPONENT_ID = 4096
MAX_GAP_KEY = MAX_COMPONENT_ID + 256
OVERLAY_VERSION = 1
EDIT_SOURCE = CUSTOMER_EDIT

TOO_LARGE = store_module.REVIEW_TOO_LARGE
UNREADABLE = store_module.REVIEW_UNREADABLE
BAD_FIELD = "invalid field"
BAD_VALUE = "invalid value"
BAD_IDENTIFIER = "invalid identifier"
BAD_COMPONENT_ID = "invalid component id"
BAD_GAP_KEY = "invalid gap key"
BAD_USER = "invalid user"
NO_EDITS = "no edits given"
NOT_ACKNOWLEDGED = "acknowledgement required"
NO_ANALYSIS = "no analysis to finalize"
NOT_ANALYZED = "review changes not yet analyzed"
CHANGED = "stored result changed during finalize"
REDACTED_NOTE = "contained credential-shaped text or exceeded the length limit; value altered"

# Applied before enrichment: they change what the vulnerability and support lookups are asked.
PRE_FIELDS = frozenset({"name", "version", "producer", "identifiers", "origin"})
# Applied after enrichment: presentation level, and they must win over looked-up data.
POST_FIELDS = frozenset({"support_level", "end_of_support", "licenses", "device_functions", "mitigation"})
EDIT_FIELDS = PRE_FIELDS | POST_FIELDS
_TEXT_FIELDS = {"name", "version", "producer"}
_LIST_FIELDS = {"licenses", "device_functions"}
# the unknown_fields flag a customer's value replaces: they have now provided it
_CLEARS_FLAG = {"name": "name", "version": "version", "producer": "producer", "origin": "origin",
                "support_level": "support_lookup", "end_of_support": "support_lookup"}
_KINDS = frozenset(get_args(GapKind))
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


@dataclass(frozen=True)
class Confirmation:
    at: datetime


@dataclass(frozen=True)
class EditValue:
    value: Any  # str, None, or a tuple of str; enums and dates as their text
    at: datetime
    redacted: bool = False


@dataclass(frozen=True)
class Resolution:
    justification: str
    at: datetime


def _empty() -> Mapping:
    return MappingProxyType({})


@dataclass(frozen=True)
class Overlay:
    """The customer's review decisions for one job (empty when there are none)."""
    revision: int = 0
    confirmed: Mapping[str, Confirmation] = field(default_factory=_empty)
    edits: Mapping[str, Mapping[str, EditValue]] = field(default_factory=_empty)
    resolutions: Mapping[str, Resolution] = field(default_factory=_empty)


@dataclass(frozen=True)
class FinalizeRecord:
    job_id: str
    finalized_by: str
    finalized_at: datetime
    result_sha256: str


# ------------------------------------------------------------- validation

def _component_id(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_COMPONENT_ID:
        raise ValueError(BAD_COMPONENT_ID)
    return value


def parse_gap_key(key: object) -> tuple[str, str | None, str]:
    """(kind, component id or None, field) of a Gap.key, which is f"{kind}:{id or '-'}:{field}".
    Ids can hold ':' (purl-like) and so can fields (upload:3): the kind is the first segment, a
    document-level gap is "-:" and then the field, otherwise the field is the last segment."""
    if not isinstance(key, str) or len(key) > MAX_GAP_KEY or not key.isprintable():
        raise ValueError(BAD_GAP_KEY)
    kind, _, rest = key.partition(":")
    if kind not in _KINDS:
        raise ValueError(BAD_GAP_KEY)
    if rest.startswith("-:"):
        component, gap_field = None, rest[2:]
    else:
        component, _, gap_field = rest.rpartition(":")
        if not component:
            raise ValueError(BAD_GAP_KEY)
    if not gap_field:
        raise ValueError(BAD_GAP_KEY)
    return kind, component, gap_field


def _text(value: object, cap: int) -> tuple[str, bool]:
    """(scrubbed text, altered). Too long raises the size error, empty after scrubbing is invalid."""
    if not isinstance(value, str):
        raise ValueError(BAD_VALUE)
    if len(value) > cap:
        raise JobError(TOO_LARGE)
    text, altered = scrub(value, cap)
    if not text or text == "…":
        raise ValueError(BAD_VALUE)
    return text, altered


def _items(value: object, error: str) -> list:
    if not isinstance(value, (list, tuple)):
        raise ValueError(error)
    if len(value) > MAX_LIST:
        raise JobError(TOO_LARGE)
    return list(value)


def _identifier(value: object) -> str:
    if not isinstance(value, str) or len(value) > MAX_INPUT:
        raise ValueError(BAD_IDENTIFIER)
    clean = safe_identifier(value)
    if not clean or clean != value.strip():  # a rejected or partly dropped identifier is never silent
        raise ValueError(BAD_IDENTIFIER)
    return clean


def _enum(kind, value: object) -> str:
    try:
        return kind(value).value
    except ValueError:
        raise ValueError(BAD_VALUE) from None


def _end_of_support(value: object) -> str | None:
    if value is None:
        return None
    if isinstance(value, date) and not isinstance(value, datetime):
        return value.isoformat()
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise ValueError(BAD_VALUE)
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise ValueError(BAD_VALUE) from None


def _normalize(name: str, value: object) -> tuple[Any, bool]:
    """(value as stored, whether scrubbing altered it) for one allow-listed field."""
    if name in _TEXT_FIELDS:
        text, altered = _text(value, MAX_VALUE)
        if name == "version" and text.casefold() == "unknown":
            raise ValueError(BAD_VALUE)  # an unknown stays unknown
        return text, altered
    if name == "mitigation":
        return _text(value, MAX_JUSTIFICATION)
    if name == "origin":
        return _enum(Origin, value), False
    if name == "support_level":
        return _enum(SupportLevel, value), False
    if name == "end_of_support":
        return _end_of_support(value), False
    if name == "identifiers":
        seen: list[str] = []
        for item in _items(value, BAD_IDENTIFIER):
            clean = _identifier(item)
            if clean not in seen:
                seen.append(clean)
        return seen, False
    scrubbed = [_text(item, MAX_VALUE) for item in _items(value, BAD_VALUE)]  # licenses, device_functions
    return [t for t, _ in scrubbed], any(a for _, a in scrubbed)


def _check_stored(name: str, value: object) -> None:
    """Shape check of a value read back from review.json (it was normalized when written)."""
    def text(v, cap):
        return isinstance(v, str) and 1 <= len(v) <= cap
    if name in _TEXT_FIELDS:
        ok = text(value, MAX_VALUE)
    elif name == "mitigation":
        ok = text(value, MAX_JUSTIFICATION)
    elif name in ("origin", "support_level"):
        ok = value in {e.value for e in (Origin if name == "origin" else SupportLevel)}
    elif name == "end_of_support":
        ok = value is None or (isinstance(value, str) and _DATE.fullmatch(value) is not None)
        if ok and value is not None:
            date.fromisoformat(value)
    else:
        ok = isinstance(value, list) and len(value) <= MAX_LIST and all(
            text(v, MAX_INPUT if name == "identifiers" else MAX_VALUE) for v in value)
    if not ok:
        raise ValueError


# ---------------------------------------------------------- persisted form

def _fresh() -> dict:
    return {"v": OVERLAY_VERSION, "revision": 0, "confirmed": {}, "edits": {}, "resolutions": {}}


def _state(raw: bytes | None) -> dict:
    """The validated stored state; JobError(UNREADABLE) when it is anything else. Silently
    dropping the customer's decisions would be worse than refusing to run."""
    if raw is None:
        return _fresh()
    try:
        state = json.loads(raw)
        if (not isinstance(state, dict) or set(state) != set(_fresh()) or state["v"] != OVERLAY_VERSION
                or type(state["revision"]) is not int or state["revision"] < 0):
            raise ValueError
        for table in ("confirmed", "edits", "resolutions"):
            if not isinstance(state[table], dict):
                raise ValueError
        for cid, entry in state["confirmed"].items():
            _component_id(cid)
            datetime.fromisoformat(entry["at"])
            if set(entry) != {"at"}:
                raise ValueError
        for cid, fields in state["edits"].items():
            _component_id(cid)
            if not isinstance(fields, dict) or not fields:
                raise ValueError
            for name, entry in fields.items():
                if name not in EDIT_FIELDS or set(entry) != {"value", "at", "redacted"} or not isinstance(
                        entry["redacted"], bool):
                    raise ValueError
                _check_stored(name, entry["value"])
                datetime.fromisoformat(entry["at"])
        for key, entry in state["resolutions"].items():
            parse_gap_key(key)
            if set(entry) != {"justification", "at"} or not isinstance(entry["justification"], str) or not (
                    1 <= len(entry["justification"]) <= MAX_JUSTIFICATION):
                raise ValueError
            datetime.fromisoformat(entry["at"])
        if _count(state) > MAX_ENTRIES:
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise JobError(UNREADABLE) from None
    return state


def _count(state: dict) -> int:
    return (len(state["confirmed"]) + sum(len(f) for f in state["edits"].values())
            + len(state["resolutions"]))


def _dumps(state: dict) -> bytes:
    return json.dumps(state, sort_keys=True).encode("ascii")  # ASCII escapes: any text is storable


def load_overlay(store: JobStore, job_id: str, owner_id: str) -> Overlay:
    """JobNotFound for an unknown or foreign job; JobError("review data unreadable") when the stored
    file is corrupt, oversized or not a regular file."""
    state = _state(store.read_overlay(job_id, owner_id))
    when = datetime.fromisoformat
    return Overlay(
        state["revision"],
        MappingProxyType({c: Confirmation(when(e["at"])) for c, e in sorted(state["confirmed"].items())}),
        MappingProxyType({c: MappingProxyType({
            n: EditValue(tuple(e["value"]) if isinstance(e["value"], list) else e["value"],
                         when(e["at"]), e["redacted"]) for n, e in sorted(f.items())})
            for c, f in sorted(state["edits"].items())}),
        MappingProxyType({k: Resolution(e["justification"], when(e["at"]))
                          for k, e in sorted(state["resolutions"].items())}))


def _mutate(store: JobStore, job_id: str, owner_id: str, change: Callable[[dict, str], bool]) -> None:
    """One review action: validate (before the lock), then read-modify-write under the store lock.
    `change` edits the state and says whether it changed anything; only a real change is written
    and bumps the revision (once per action)."""
    def update(raw: bytes | None) -> bytes | None:
        state = _state(raw)
        if not change(state, store.timestamp()):
            return None
        state["revision"] += 1
        if _count(state) > MAX_ENTRIES:
            raise JobError(TOO_LARGE)
        return _dumps(state)
    store.update_overlay(job_id, owner_id, update)


# ----------------------------------------------------------------- actions

def confirm_component(store: JobStore, job_id: str, owner_id: str, component_id: str) -> None:
    """Record that the customer confirms an AI-extracted or low-confidence component. A component
    with nothing to confirm is left as it is when the analysis next runs."""
    cid = _component_id(component_id)

    def change(state: dict, now: str) -> bool:
        if cid in state["confirmed"]:
            return False
        state["confirmed"][cid] = {"at": now}
        return True
    _mutate(store, job_id, owner_id, change)


def unconfirm_component(store: JobStore, job_id: str, owner_id: str, component_id: str) -> None:
    cid = _component_id(component_id)
    _mutate(store, job_id, owner_id, lambda state, now: state["confirmed"].pop(cid, None) is not None)


def edit_component(store: JobStore, job_id: str, owner_id: str, component_id: str, **fields: object) -> None:
    """Correct allow-listed fields of a component. All values are validated first: one bad value
    stores none of the edit."""
    cid = _component_id(component_id)
    if not fields:
        raise ValueError(NO_EDITS)
    if not set(fields) <= EDIT_FIELDS:
        raise ValueError(BAD_FIELD)
    prepared = {name: _normalize(name, value) for name, value in sorted(fields.items())}

    def change(state: dict, now: str) -> bool:
        stored = state["edits"].setdefault(cid, {})
        changed = False
        for name, (value, altered) in prepared.items():
            current = stored.get(name)
            if current is None or current["value"] != value or current["redacted"] != altered:
                stored[name] = {"value": value, "at": now, "redacted": altered}
                changed = True
        return changed
    _mutate(store, job_id, owner_id, change)


def revert_component_edit(store: JobStore, job_id: str, owner_id: str, component_id: str, field: str) -> None:
    cid = _component_id(component_id)
    if field not in EDIT_FIELDS:
        raise ValueError(BAD_FIELD)

    def change(state: dict, now: str) -> bool:
        stored = state["edits"].get(cid)
        if not stored or stored.pop(field, None) is None:
            return False
        if not stored:
            del state["edits"][cid]
        return True
    _mutate(store, job_id, owner_id, change)


def resolve_gap(store: JobStore, job_id: str, owner_id: str, gap_key: str, justification: str) -> None:
    """Attach the customer's justification to a gap. The gap stays in the list, with the text."""
    parse_gap_key(gap_key)
    text, _ = _text(justification, MAX_JUSTIFICATION)

    def change(state: dict, now: str) -> bool:
        current = state["resolutions"].get(gap_key)
        if current is not None and current["justification"] == text:
            return False
        state["resolutions"][gap_key] = {"justification": text, "at": now}
        return True
    _mutate(store, job_id, owner_id, change)


def clear_gap_resolution(store: JobStore, job_id: str, owner_id: str, gap_key: str) -> None:
    parse_gap_key(gap_key)
    _mutate(store, job_id, owner_id, lambda state, now: state["resolutions"].pop(gap_key, None) is not None)


# ---------------------------------------------------------------- applying

def _set_edit(c: Component, name: str, edit: EditValue) -> None:
    value = edit.value
    if name == "mitigation":
        c.unknown_fields["mitigation"] = UnknownInfo(reason=Reason.unknown, justification=value)
    elif name == "origin":
        c.origin = Origin(value)
    elif name == "support_level":
        c.support_level = SupportLevel(value)
    elif name == "end_of_support":
        c.end_of_support = None if value is None else date.fromisoformat(value)
    elif name in ("identifiers", "licenses", "device_functions"):
        setattr(c, name, list(value))
    else:
        setattr(c, name, value)
    if name in _CLEARS_FLAG:
        c.unknown_fields.pop(_CLEARS_FLAG[name], None)
    c.unknown_fields.pop(f"{name}_redacted", None)  # the new value replaces the altered one
    if edit.redacted:
        c.unknown_fields[f"{name}_redacted"] = UnknownInfo(reason=Reason.unknown, justification=REDACTED_NOTE)


def _entry(source: str, detail: str) -> Provenance:
    return Provenance(source=source, detail=detail, confidence=Confidence.customer_entered)


def _apply_edits(c: Component, c_edits: Mapping[str, EditValue] | None, names: frozenset[str]) -> Component:
    chosen = sorted(n for n in (c_edits or ()) if n in names)
    if not chosen:
        return c
    out = c.model_copy(deep=True)
    for name in chosen:
        _set_edit(out, name, c_edits[name])
    out.provenance.append(_entry(EDIT_SOURCE, ",".join(chosen)))
    return out


def apply_pre_enrich(components: list[Component], overlay: Overlay) -> list[Component]:
    """New components with the identity and lookup-affecting edits (name, version, producer,
    identifiers, origin) applied: the lookups then ask about what the customer corrected. Ids are
    never recomputed. Inputs are not changed."""
    return [_apply_edits(c, overlay.edits.get(c.id), PRE_FIELDS) for c in components]


def _unconfirmed(c: Component) -> bool:
    kinds = {p.confidence for p in c.provenance}
    return (Confidence.ai_unconfirmed in kinds or Confidence.scanned_low in kinds) and not any(
        p.source == CUSTOMER_CONFIRMATION for p in c.provenance)


def apply_post_enrich(components: list[Component], overlay: Overlay) -> list[Component]:
    """New components with the presentation edits applied after enrichment, a mitigation for a
    resolved legacy_no_mitigation gap (so analyze stops reporting the missing mitigation and the
    justification is shown with the component), and the customer's confirmations. An explicit
    mitigation edit wins over a resolution. Inputs are not changed."""
    legacy = {cid: r for kind, cid, r in _resolutions(overlay) if kind == "legacy_no_mitigation" and cid}
    out: list[Component] = []
    for c in components:
        edits = overlay.edits.get(c.id)
        result = _apply_edits(c, edits, POST_FIELDS)
        resolved = legacy.get(c.id) if "mitigation" not in (edits or {}) else None
        confirm = c.id in overlay.confirmed and _unconfirmed(c)
        if resolved is not None or confirm:
            result = result if result is not c else c.model_copy(deep=True)
            if resolved is not None:
                result.unknown_fields["mitigation"] = UnknownInfo(reason=Reason.unknown,
                                                                  justification=resolved.justification)
            if confirm:
                result.provenance.append(_entry(CUSTOMER_CONFIRMATION, ""))
        out.append(result)
    return out


def _resolutions(overlay: Overlay):
    for key, resolution in overlay.resolutions.items():
        kind, cid, _ = parse_gap_key(key)
        yield kind, cid, resolution


def apply_gap_resolutions(gaps: tuple[Gap, ...] | list[Gap], overlay: Overlay) -> tuple[Gap, ...]:
    """The same gaps, in the same order, with the customer's justification on the resolved ones.
    A resolution never removes a gap."""
    out = []
    for gap in gaps:
        resolution = overlay.resolutions.get(gap.key)
        out.append(gap if resolution is None else gap.model_copy(update={"justification": resolution.justification}))
    return tuple(out)


def unmatched_component_entries(component_ids: set[str], overlay: Overlay) -> int:
    """How many confirmations and edited fields refer to a component that is not in the run."""
    return (sum(1 for cid in overlay.confirmed if cid not in component_ids)
            + sum(len(fields) for cid, fields in overlay.edits.items() if cid not in component_ids))


def unmatched_resolutions(component_ids: set[str], gaps: tuple[Gap, ...] | list[Gap], overlay: Overlay) -> int:
    """How many resolutions match no gap. A legacy_no_mitigation resolution for a present component
    was applied as its mitigation (so its gap is gone) and counts as matched."""
    keys = {g.key for g in gaps}
    count = 0
    for key, (kind, cid, _) in zip(overlay.resolutions, _resolutions(overlay)):
        if key in keys or (kind == "legacy_no_mitigation" and cid in component_ids):
            continue
        count += 1
    return count


# ---------------------------------------------------------------- reset

def reset_review(store: JobStore, job_id: str, owner_id: str) -> None:
    """Replace the review state with an empty one: the way out of an unreadable review.json (or a
    fresh start). Same rules as any action: JobBusy during a run, JobLocked once finalized. The
    revision becomes max(old revision when readable, revision of the last stored analysis) + 1,
    so it is always newer than the stored analysis and finalize needs a re-run first."""
    from fda_sbom.jobs import pipeline  # the pipeline imports this module

    def update(raw: bytes | None) -> bytes:
        try:
            floor = _state(raw)["revision"]
        except JobError:
            floor = 0
        try:
            summary = pipeline.load_result_summary(store, job_id, owner_id)
            floor = max(floor, summary.overlay_revision if summary else 0)
        except JobError:
            pass
        state = _fresh()
        state["revision"] = floor + 1
        return _dumps(state)
    store.update_overlay(job_id, owner_id, update)


# ---------------------------------------------------------------- finalize

def finalize(store: JobStore, job_id: str, user_id: str, *, acknowledged: bool,
             now: Callable[[], datetime] | None = None) -> FinalizeRecord:
    """The owning user permanently locks the job. Only the owner can (the job is looked up by the
    user's id), `acknowledged` must be True (the tool is a drafting aid and the customer owns the
    submission), the stored result and summary must verify and cover every review action (re-run
    the analysis after editing), and no run may be active. The result's sha256 is pinned in the
    same transaction that sets finalized_by and finalized_at. The pipeline has no path to this.
    The (slow) hash of the result is computed BEFORE the transaction, outside the store's write
    lock; inside it only cheap checks run: the result file, the summary and the review revision
    must be exactly what was verified, else JobError("stored result changed during finalize")."""
    from fda_sbom.jobs import pipeline  # the pipeline imports this module

    if not isinstance(user_id, str) or not user_id.strip():
        raise ValueError(BAD_USER)
    if acknowledged is not True:
        raise ValueError(NOT_ACKNOWLEDGED)
    if store.get_job(job_id, user_id).status != "open":  # fail before hashing anything
        raise JobLocked(store_module.LOCKED)
    identity = store.result_identity(job_id, user_id, pipeline.RESULT_BLOB)
    summary = pipeline.load_result_summary(store, job_id, user_id, verify=True)  # slow: no lock held
    if summary is None:
        raise JobError(NO_ANALYSIS)
    revision = load_overlay(store, job_id, user_id).revision
    if revision > summary.overlay_revision:
        raise JobError(NOT_ANALYZED)

    def recheck() -> str:
        now_summary = pipeline.load_result_summary(store, job_id, user_id)
        if (store.result_identity(job_id, user_id, pipeline.RESULT_BLOB) != identity
                or now_summary is None or now_summary.run_id != summary.run_id
                or now_summary.result_sha256 != summary.result_sha256
                or load_overlay(store, job_id, user_id).revision != revision):
            raise JobError(CHANGED)
        return summary.result_sha256
    record = store.finalize_job(job_id, user_id, recheck, at=None if now is None else now())
    return FinalizeRecord(record.id, record.finalized_by, record.finalized_at, record.finalized_sha256)
