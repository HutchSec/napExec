"""Merge raw check results (+ optional nxc DB) into ranked findings."""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import CheckResult, LoginSuccess
from .nxcdb import NxcDbHarvester


@dataclass
class CredAccess:
    domain: str
    username: str
    secret: str
    secret_type: str
    # protocol -> set of (ip, hostname, admin)
    access: dict[str, set[tuple[str, str, bool]]] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.domain.lower(), self.username.lower(), self.secret)

    def label(self) -> str:
        dom = f"{self.domain}\\" if self.domain else ""
        shown = self.secret if self.secret_type == "password" else f"<{self.secret_type}>"
        return f"{dom}{self.username}:{shown}"

    def admin_hosts(self) -> set[str]:
        hosts: set[str] = set()
        for entries in self.access.values():
            for ip, host, admin in entries:
                if admin:
                    hosts.add(host or ip)
        return hosts

    def all_hosts(self) -> set[str]:
        hosts: set[str] = set()
        for entries in self.access.values():
            for ip, host, _ in entries:
                hosts.add(host or ip)
        return hosts


@dataclass
class Summary:
    hosts: set[str] = field(default_factory=set)
    creds: dict[tuple[str, str, str], CredAccess] = field(default_factory=dict)
    vulns: list = field(default_factory=list)        # list[Finding]
    loot: list = field(default_factory=list)         # list[Finding]
    enum: list = field(default_factory=list)         # list[Finding]
    errors: list[str] = field(default_factory=list)
    db_errors: list[str] = field(default_factory=list)

    # -- counts -----------------------------------------------------------
    @property
    def valid_cred_count(self) -> int:
        return len(self.creds)

    @property
    def admin_count(self) -> int:
        return sum(1 for c in self.creds.values() if c.admin_hosts())


class Aggregator:
    def __init__(self, workspace: str = "default", use_db: bool = True):
        self.workspace = workspace
        self.use_db = use_db
        self.summary = Summary()

    def add_result(self, result: CheckResult) -> None:
        s = self.summary
        if result.error and result.error != "dry-run":
            s.errors.append(f"[{result.check_id}] {result.target}: {result.error}")
        for login in result.logins:
            s.hosts.add(login.hostname or login.ip)
            self._add_login(login)
        for f in result.findings:
            s.hosts.add(f.hostname or f.ip)
            if f.kind == "vuln":
                s.vulns.append(f)
            elif f.kind in ("loot", "dump"):
                s.loot.append(f)
            else:
                s.enum.append(f)

    def _add_login(self, login: LoginSuccess) -> None:
        key = login.cred_key()
        ca = self.summary.creds.get(key)
        if ca is None:
            ca = CredAccess(
                domain=login.domain,
                username=login.username,
                secret=login.secret,
                secret_type=login.secret_type,
            )
            self.summary.creds[key] = ca
        ca.access.setdefault(login.protocol, set()).add(
            (login.ip, login.hostname, login.admin)
        )

    def enrich_from_db(self) -> None:
        if not self.use_db:
            return
        h = NxcDbHarvester(self.workspace).harvest()
        self.summary.db_errors.extend(h.errors)
        for adm in h.admins:
            # mark/añadir admin relations discovered in the DB
            for ca in self.summary.creds.values():
                if ca.username.lower() == adm.username.lower():
                    entries = ca.access.setdefault(adm.protocol, set())
                    entries.add((adm.ip, adm.hostname, True))

    # -- ranked views -----------------------------------------------------

    def quick_wins(self) -> list[str]:
        """Human-ordered 'look here first' lines."""
        wins: list[str] = []
        for ca in sorted(
            self.summary.creds.values(),
            key=lambda c: (len(c.admin_hosts()), len(c.all_hosts())),
            reverse=True,
        ):
            admins = ca.admin_hosts()
            if admins:
                wins.append(
                    f"ADMIN  {ca.label()}  ->  {', '.join(sorted(admins))}"
                )
        for f in self.summary.vulns:
            wins.append(f"VULN   [{f.check_id}] {f.hostname or f.ip}: {f.text}")
        return wins

    def credential_valid(self) -> list[CredAccess]:
        return list(self.summary.creds.values())
