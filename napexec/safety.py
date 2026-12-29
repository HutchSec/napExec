"""Safety rails: lockout assessment and scope handling.

These guardrails exist because "run every check" is dangerous on a live
engagement. The two biggest footguns are account lockout (from spraying) and
hitting hosts that are out of scope.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

LOCKOUT_RE = re.compile(r"Account Lockout Threshold:\s*(?P<val>\S+)", re.IGNORECASE)


@dataclass
class LockoutInfo:
    threshold: int | None  # None = unknown, 0 = disabled
    raw: str = ""

    @property
    def disabled(self) -> bool:
        return self.threshold == 0

    @property
    def known(self) -> bool:
        return self.threshold is not None


def parse_lockout_threshold(nxc_output: str) -> LockoutInfo:
    """Parse an nxc --pass-pol output for the lockout threshold."""
    m = LOCKOUT_RE.search(nxc_output)
    if not m:
        return LockoutInfo(threshold=None)
    val = m.group("val").strip().strip(".")
    if val.lower() in ("none", "0", "disabled"):
        return LockoutInfo(threshold=0, raw=val)
    try:
        return LockoutInfo(threshold=int(val), raw=val)
    except ValueError:
        return LockoutInfo(threshold=None, raw=val)


def spray_is_safe(
    password_count: int,
    lockout: LockoutInfo,
    margin: int = 1,
) -> tuple[bool, str]:
    """Decide whether a spray of `password_count` passwords/account is safe.

    Returns (safe, reason). Unknown threshold is treated as unsafe for more
    than one password unless the caller forces it.
    """
    if password_count <= 1:
        return True, "single password per account"
    if not lockout.known:
        return (
            False,
            "lockout threshold unknown; refusing multi-password spray "
            "(use --force or supply one password)",
        )
    if lockout.disabled:
        return True, "lockout disabled on target policy"
    safe_count = max(lockout.threshold - margin, 0)
    if password_count <= safe_count:
        return True, f"{password_count} <= safe budget {safe_count} (threshold {lockout.threshold})"
    return (
        False,
        f"{password_count} passwords exceeds safe budget {safe_count} "
        f"(lockout threshold {lockout.threshold}, margin {margin})",
    )


def normalize_targets(raw_targets: list[str]) -> list[str]:
    """Validate/clean a target list. Keeps IPs, CIDRs, ranges and hostnames.

    napExec only ever passes through targets the user supplied; it never
    expands a CIDR into individual hosts on its own, so scope stays exactly
    what was provided.
    """
    out: list[str] = []
    for t in raw_targets:
        t = t.strip()
        if not t or t.startswith("#"):
            continue
        out.append(t)
    return out


def count_hosts(targets: list[str]) -> int | None:
    """Best-effort count of hosts covered (for the pre-run summary)."""
    total = 0
    for t in targets:
        try:
            if "/" in t:
                total += ipaddress.ip_network(t, strict=False).num_addresses
            else:
                total += 1
        except ValueError:
            total += 1  # hostname or range
    return total
