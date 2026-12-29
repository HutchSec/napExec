"""Loading and representation of the napExec check plan."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

try:
    import yaml
except ImportError as e:  # pragma: no cover
    raise SystemExit(
        "napExec requires PyYAML. Install it with:  pip install pyyaml"
    ) from e


DEFAULT_PLAN = os.path.join(os.path.dirname(__file__), "checks.yaml")

VALID_KINDS = {"login", "enum", "loot", "vuln", "dump", "exec"}


@dataclass
class Check:
    id: str
    protocol: str
    kind: str
    args: list[str] = field(default_factory=list)
    note: str = ""
    requires_creds: bool = False  # per-check override (e.g. dump checks in active phase)


@dataclass
class Phase:
    name: str
    description: str
    requires_creds: bool
    active: bool
    checks: list[Check]


@dataclass
class Plan:
    phases: list[Phase]

    def phase(self, name: str) -> Phase | None:
        return next((p for p in self.phases if p.name == name), None)

    def phase_names(self) -> list[str]:
        return [p.name for p in self.phases]


def load_plan(path: str | None = None) -> Plan:
    path = path or DEFAULT_PLAN
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    phases: list[Phase] = []
    for pr in data.get("phases", []):
        checks: list[Check] = []
        for cr in pr.get("checks", []):
            kind = cr.get("kind", "enum")
            if kind not in VALID_KINDS:
                raise ValueError(f"check {cr.get('id')!r}: invalid kind {kind!r}")
            checks.append(
                Check(
                    id=cr["id"],
                    protocol=cr["protocol"],
                    kind=kind,
                    args=[str(a) for a in cr.get("args", [])],
                    note=cr.get("note", ""),
                    requires_creds=bool(cr.get("requires_creds", False)),
                )
            )
        phases.append(
            Phase(
                name=pr["name"],
                description=pr.get("description", ""),
                requires_creds=bool(pr.get("requires_creds", False)),
                active=bool(pr.get("active", False)),
                checks=checks,
            )
        )
    if not phases:
        raise ValueError("check plan contains no phases")
    return Plan(phases=phases)
