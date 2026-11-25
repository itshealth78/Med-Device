from datetime import date, datetime
from enum import Enum

from pydantic import BaseModel, Field


MAX_VULNS_PER_COMPONENT = 500  # vulnerabilities kept per component (the rest are flagged vulns_truncated)


class Reason(str, Enum):
    unknown = "unknown"
    withheld = "withheld"
    ai_unconfirmed = "ai_unconfirmed"


class Confidence(str, Enum):
    verified = "verified"
    parsed = "parsed"
    scanned_low = "scanned_low"
    ai_unconfirmed = "ai_unconfirmed"
    customer_entered = "customer_entered"


class Origin(str, Enum):
    commercial = "commercial"
    open_source = "open_source"
    manufacturer = "manufacturer"
    unknown = "unknown"


class SupportLevel(str, Enum):
    actively_maintained = "actively_maintained"
    no_longer_maintained = "no_longer_maintained"
    abandoned = "abandoned"
    unknown = "unknown"


class Provenance(BaseModel):
    source: str  # input kind
    detail: str  # file name or question id
    confidence: Confidence


class Hash(BaseModel):
    algorithm: str
    value: str


class UnknownInfo(BaseModel):
    reason: Reason
    justification: str = ""


class Vulnerability(BaseModel):
    id: str
    source: str
    in_kev: bool
    looked_up_on: date
    customer_rationale: str = ""
    aliases: list[str] = []  # other ids OSV gives the same advisory (CVE ids for a GHSA or PYSEC entry)


def _default_lookup_status() -> dict[str, str]:
    # values: ok | failed | not_run
    return {"vuln": "not_run", "support": "not_run"}


class Component(BaseModel):
    id: str = ""  # stable, assigned from the normalized identity by merge()
    name: str = Field(min_length=1)
    producer: str | None = None
    version: str = "unknown"
    identifiers: list[str] = []  # purl/CPE
    hashes: list[Hash] = []
    licenses: list[str] = []
    origin: Origin = Origin.unknown
    depends_on: list[str] = []
    provenance: list[Provenance] = []
    support_level: SupportLevel = SupportLevel.unknown
    end_of_support: date | None = None
    device_functions: list[str] = []
    vulnerabilities: list[Vulnerability] = []
    lookup_status: dict[str, str] = Field(default_factory=_default_lookup_status)
    unknown_fields: dict[str, UnknownInfo] = {}


class SbomDocument(BaseModel):
    device_name: str
    build_version: str
    components: list[Component]
    author: str
    generation_context: str
    created: datetime
