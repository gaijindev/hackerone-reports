"""Dream Hunt: dream schema and validation (spec section 3.2).

A dream with no parents, no why-now source or no kill test is discarded
by the parser, never repaired by hand. This module only validates and
files dreams; it generates nothing and sends no traffic.
"""
from __future__ import annotations

from dataclasses import dataclass, field

REQUIRED = ("claim", "parents", "why_now", "target_shape", "kill_test", "expected_evidence")


@dataclass
class Dream:
    claim: str
    parents: list
    why_now: str
    target_shape: str
    kill_test: str
    expected_evidence: str
    do_not_test: list = field(default_factory=list)
    fate: str = "open"  # open, killed-duplicate, killed-renamed, killed-environment, survivor, repeat, untestable

    def validate(self) -> list[str]:
        problems = []
        for name in REQUIRED:
            value = getattr(self, name)
            if not value or (isinstance(value, list) and len(value) < 1):
                problems.append(f"missing {name}")
        if isinstance(self.parents, list) and 0 < len(self.parents) < 2:
            problems.append("needs at least two parents")
        return problems

    @property
    def is_valid(self) -> bool:
        return not self.validate()


def dream_from_dict(d: dict) -> Dream:
    return Dream(
        claim=d.get("claim", ""),
        parents=d.get("parents", []),
        why_now=d.get("why_now", ""),
        target_shape=d.get("target_shape", ""),
        kill_test=d.get("kill_test", ""),
        expected_evidence=d.get("expected_evidence", ""),
        do_not_test=d.get("do_not_test", []),
    )
