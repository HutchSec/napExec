"""Data models shared across napExec."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# --- credentials -----------------------------------------------------------

@dataclass(frozen=True)
class Credential:
    """A single credential used for authenticated phases."""

    username: str
    secret: str = ""
    secret_type: str = "password"  # password | hash | aesKey | ccache
    domain: str = ""
    local_auth: bool = False

    def nxc_flags(self) -> list[str]:
        """Build the nxc auth flags for this credential."""
        flags: list[str] = ["-u", self.username]
        if self.secret_type == "hash":
            flags += ["-H", self.secret]
        elif self.secret_type == "aesKey":
            flags += ["--aesKey", self.secret]
        elif self.secret_type == "ccache":
            flags += ["--use-kcache"]
        else:
            flags += ["-p", self.secret]
        if self.local_auth:
            flags += ["--local-auth"]
        elif self.domain:
            flags += ["-d", self.domain]
        return flags

    def label(self) -> str:
        dom = self.domain or (".\\" if self.local_auth else "")
        shown = self.secret if self.secret_type == "password" else f"<{self.secret_type}>"
        return f"{dom}{self.username}:{shown}"


# --- results ---------------------------------------------------------------

@dataclass
class LoginSuccess:
    protocol: str
    ip: str
    hostname: str
    domain: str
    username: str
    secret: str
    secret_type: str
    admin: bool = False

    def cred_key(self) -> tuple[str, str, str]:
        return (self.domain.lower(), self.username.lower(), self.secret)


@dataclass
class Finding:
    """A notable `[+]` result from a non-login check (loot, vuln, enum)."""

    check_id: str
    kind: str          # vuln | loot | enum | dump | exec
    protocol: str
    ip: str
    hostname: str
    text: str


@dataclass
class CheckResult:
    check_id: str
    phase: str
    kind: str
    protocol: str
    target: str
    command: list[str]
    returncode: int = -1
    timed_out: bool = False
    duration_s: float = 0.0
    raw_output: str = ""
    logins: list[LoginSuccess] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # keep raw_output out of the compact structured export by default
        return d
