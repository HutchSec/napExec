"""Run nxc and parse its output into structured results."""

from __future__ import annotations

import re
import shutil
import subprocess
import time

from .config import Check
from .models import CheckResult, Credential, Finding, LoginSuccess

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# PROTO  IP  PORT  HOST  <message>
LINE_RE = re.compile(
    r"^(?P<proto>[A-Z0-9]+)\s+"
    r"(?P<ip>[0-9A-Fa-f:.]+)\s+"
    r"(?P<port>\d+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<msg>.*\S)\s*$"
)
PWNED_RE = re.compile(r"\(Pwn3d!\)")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _parse_login(account: str, secret_hint: str) -> tuple[str, str]:
    """Split a `domain\\user` (or `user`) token into (domain, user)."""
    account = account.strip()
    if "\\" in account:
        domain, user = account.split("\\", 1)
    elif "/" in account:
        domain, user = account.split("/", 1)
    else:
        domain, user = "", account
    return domain, user


class NxcRunner:
    def __init__(
        self,
        nxc_path: str = "nxc",
        timeout: int = 300,
        dc_ip: str = "",
        kerberos: bool = False,
        jitter: str = "",
        workspace: str = "",
        extra_args: list[str] | None = None,
        dry_run: bool = False,
    ):
        self.nxc_path = nxc_path
        self.timeout = timeout
        self.dc_ip = dc_ip
        self.kerberos = kerberos
        self.jitter = jitter
        self.workspace = workspace
        self.extra_args = extra_args or []
        self.dry_run = dry_run

    # -- command construction ------------------------------------------------

    def resolve_binary(self) -> str | None:
        """Return the absolute nxc path, or None if not found."""
        return shutil.which(self.nxc_path) or (
            self.nxc_path if "/" in self.nxc_path else None
        )

    def build_command(
        self,
        check: Check,
        target: str,
        cred: Credential | None,
        continue_on_success: bool = False,
    ) -> list[str]:
        cmd: list[str] = [self.nxc_path, check.protocol, target]
        if cred is not None:
            cmd += cred.nxc_flags()
        if self.kerberos:
            cmd += ["-k"]
        if self.dc_ip and check.protocol in ("ldap", "smb"):
            cmd += ["--dc-ip", self.dc_ip]
        if self.jitter:
            cmd += ["--jitter", self.jitter]
        if continue_on_success:
            cmd += ["--continue-on-success"]
        # expand {outdir} placeholders handled by caller before passing args
        cmd += check.args
        cmd += self.extra_args
        return cmd

    # -- execution -----------------------------------------------------------

    def run(
        self,
        check: Check,
        target: str,
        cred: Credential | None = None,
        continue_on_success: bool = False,
    ) -> CheckResult:
        cmd = self.build_command(check, target, cred, continue_on_success)
        result = CheckResult(
            check_id=check.id,
            phase="",  # filled by caller
            kind=check.kind,
            protocol=check.protocol,
            target=target,
            command=cmd,
        )
        if self.dry_run:
            result.returncode = 0
            result.error = "dry-run"
            return result

        start = time.time()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout,
            )
            result.returncode = proc.returncode
            result.raw_output = (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired as e:
            result.timed_out = True
            result.returncode = -1
            result.raw_output = (e.stdout or "") if isinstance(e.stdout, str) else ""
            result.error = f"timed out after {self.timeout}s"
        except FileNotFoundError:
            result.error = f"nxc binary not found: {self.nxc_path}"
            return result
        except Exception as e:  # pragma: no cover - defensive
            result.error = f"{type(e).__name__}: {e}"
            return result
        finally:
            result.duration_s = round(time.time() - start, 2)

        self.parse(result, check)
        return result

    # -- parsing -------------------------------------------------------------

    def parse(self, result: CheckResult, check: Check) -> None:
        for raw_line in result.raw_output.splitlines():
            line = strip_ansi(raw_line).rstrip()
            m = LINE_RE.match(line)
            if not m:
                continue
            proto = m.group("proto")
            ip = m.group("ip")
            host = m.group("host")
            msg = m.group("msg")

            if "[+]" not in msg:
                continue
            after = msg.split("[+]", 1)[1].strip()
            admin = bool(PWNED_RE.search(after))
            after_clean = PWNED_RE.sub("", after).strip()

            if check.kind == "login" and ":" in after_clean:
                account, secret = after_clean.split(":", 1)
                # guard against module text that merely contains a colon
                if " " in account:
                    result.findings.append(
                        Finding(check.id, check.kind, proto, ip, host, after)
                    )
                    continue
                domain, user = _parse_login(account, secret)
                stype = (
                    "hash"
                    if check.id.endswith("_hash")
                    else "password"
                )
                result.logins.append(
                    LoginSuccess(
                        protocol=proto,
                        ip=ip,
                        hostname=host,
                        domain=domain,
                        username=user,
                        secret=secret.strip(),
                        secret_type=stype,
                        admin=admin,
                    )
                )
            else:
                result.findings.append(
                    Finding(check.id, check.kind, proto, ip, host, after)
                )
