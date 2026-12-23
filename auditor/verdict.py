"""What a check concluded about one candidate finding."""

from __future__ import annotations

from dataclasses import dataclass


# Proven by a check, not decidable by any check, and contradicted by the repository.
VERIFIED = "verified"
UNVERIFIED = "unverified"
REJECTED = "rejected"


@dataclass(frozen=True)
class Verdict:
    status: str
    reason: str | None = None
    # Set when the check knows better than the model where the proof is.
    line: int | None = None
    evidence: str | None = None
