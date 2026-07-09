"""Data models for impel results.

Everything the engine produces is a plain dataclass so it serialises cleanly to
JSON (--json) and renders through the rich layer without the two paths ever
disagreeing about shape.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any


class ProbeStatus(str, Enum):
    """Outcome of binding one interface on one pipe."""

    PRESENT = "present"          # pipe opened and interface bound -> reachable
    ACCESS_DENIED = "denied"     # pipe/interface exists but creds rejected
    BIND_REJECTED = "rejected"   # pipe opened, interface not served here
    NOT_FOUND = "absent"         # pipe does not exist on target
    UNREACHABLE = "unreachable"  # transport/network failure
    ERROR = "error"              # anything unclassified

    def is_positive(self) -> bool:
        # ACCESS_DENIED still means the surface exists; a defender should care.
        return self in (ProbeStatus.PRESENT, ProbeStatus.ACCESS_DENIED)


@dataclass
class PipeResult:
    """One interface bound (or not) against one named pipe."""

    pipe: str
    status: ProbeStatus
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class VectorResult:
    """Aggregated result for a single coercion vector on one host."""

    key: str                 # e.g. "MS-EFSR"
    family: str              # e.g. "PetitPotam"
    protocol: str            # human name
    reachable: bool          # any pipe positive
    pipes: list[PipeResult] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)

    @property
    def best_status(self) -> ProbeStatus:
        order = [
            ProbeStatus.PRESENT,
            ProbeStatus.ACCESS_DENIED,
            ProbeStatus.BIND_REJECTED,
            ProbeStatus.NOT_FOUND,
            ProbeStatus.UNREACHABLE,
            ProbeStatus.ERROR,
        ]
        present = {p.status for p in self.pipes}
        for s in order:
            if s in present:
                return s
        return ProbeStatus.ERROR

    def positive_pipes(self) -> list[str]:
        return [p.pipe for p in self.pipes if p.status.is_positive()]

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "family": self.family,
            "protocol": self.protocol,
            "reachable": self.reachable,
            "best_status": self.best_status.value,
            "methods": self.methods,
            "pipes": [p.to_dict() for p in self.pipes],
        }


@dataclass
class HostResult:
    """All vectors probed against one target."""

    target: str
    reachable: bool = False          # SMB reachable at all
    error: str = ""
    vectors: list[VectorResult] = field(default_factory=list)

    def positive_vectors(self) -> list[VectorResult]:
        return [v for v in self.vectors if v.reachable]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "reachable": self.reachable,
            "error": self.error,
            "vectors": [v.to_dict() for v in self.vectors],
        }


@dataclass
class ScanResult:
    """Top-level container for a whole run."""

    hosts: list[HostResult] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "meta": self.meta,
            "hosts": [h.to_dict() for h in self.hosts],
        }


# --- validate module models -------------------------------------------------

@dataclass
class CoercionEvent:
    """One inbound connectback observed by the listener."""

    src_ip: str
    src_port: int
    proto: str            # "smb" | "http" | "unknown"
    ts: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ValidateResult:
    """Outcome of firing one vector at a listener and watching for connectback."""

    target: str
    vector: str
    method: str
    listener: str
    fired: bool = False           # trigger sent without transport failure
    fire_detail: str = ""
    coerced: bool = False         # target connected back
    events: list[CoercionEvent] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "vector": self.vector,
            "method": self.method,
            "listener": self.listener,
            "fired": self.fired,
            "fire_detail": self.fire_detail,
            "coerced": self.coerced,
            "events": [e.to_dict() for e in self.events],
        }
