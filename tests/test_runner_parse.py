from napexec.config import Check
from napexec.models import CheckResult
from napexec.runner import NxcRunner, strip_ansi

SAMPLE = """
SMB         10.10.10.5      445    DC01             [*] Windows 10 x64 (name:DC01) (domain:corp.local)
SMB         10.10.10.5      445    DC01             [-] corp.local\\jdoe:BadPass STATUS_LOGON_FAILURE
SMB         10.10.10.5      445    DC01             [+] corp.local\\jdoe:Winter2025!
SMB         10.10.10.20     445    WS01             [+] corp.local\\jdoe:Winter2025! (Pwn3d!)
"""


def _parse(sample, check):
    r = NxcRunner()
    res = CheckResult(check.id, "spray", check.kind, check.protocol, "t", [])
    res.raw_output = sample
    r.parse(res, check)
    return res


def test_strip_ansi():
    assert strip_ansi("\x1b[32mSMB\x1b[0m hi") == "SMB hi"


def test_login_parse_counts():
    res = _parse(SAMPLE, Check("smb_login", "smb", "login"))
    assert len(res.logins) == 2
    assert sum(1 for lg in res.logins if lg.admin) == 1


def test_login_fields():
    res = _parse(SAMPLE, Check("smb_login", "smb", "login"))
    admin = next(lg for lg in res.logins if lg.admin)
    assert admin.hostname == "WS01"
    assert admin.domain == "corp.local"
    assert admin.username == "jdoe"
    assert admin.secret == "Winter2025!"


def test_vuln_finding():
    sample = "SMB  10.10.10.5  445  DC01  [+] DC01 is vulnerable to MS17-010"
    res = _parse(sample, Check("vuln_ms17010", "smb", "vuln"))
    assert len(res.findings) == 1
    assert "MS17-010" in res.findings[0].text


def test_build_command_hash():
    from napexec.models import Credential
    r = NxcRunner(dc_ip="10.0.0.1")
    cred = Credential("admin", "aabbccdd", "hash", local_auth=True)
    cmd = r.build_command(Check("x", "smb", "login"), "10.0.0.2", cred)
    assert "-H" in cmd and "aabbccdd" in cmd
    assert "--local-auth" in cmd
    assert "--dc-ip" in cmd
