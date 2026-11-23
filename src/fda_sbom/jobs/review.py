from dataclasses import dataclass

from fda_sbom.jobs.store import JobStore
from fda_sbom.model import Component

# Stub hook for Task 12c: customer confirmations, edits, gap justifications and mitigation
# text become an Overlay that is applied to the enriched components. The call order and
# signatures are fixed so 12c only fills in the bodies.


@dataclass(frozen=True)
class Overlay:
    """The customer's review decisions for one job. Empty until Task 12c."""


def load_overlay(store: JobStore, job_id: str, owner_id: str) -> Overlay:
    return Overlay()


def apply_overlay(components: list[Component], overlay: Overlay) -> list[Component]:
    return components
