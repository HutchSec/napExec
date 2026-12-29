from napexec.bloodhound import _bhce_headers, _find_zip
from napexec.config import load_plan


def test_default_plan_loads():
    plan = load_plan()
    names = plan.phase_names()
    assert {"enum", "spray", "enum-auth", "active"}.issubset(set(names))
    spray = plan.phase("spray")
    assert spray.requires_creds is True
    active = plan.phase("active")
    assert active.active is True


def test_all_checks_have_valid_kind():
    plan = load_plan()
    valid = {"login", "enum", "loot", "vuln", "dump", "exec"}
    for ph in plan.phases:
        for c in ph.checks:
            assert c.kind in valid, f"{c.id} -> {c.kind}"


def test_bhce_signature_is_deterministic_shape():
    h1 = _bhce_headers("POST", "/api/v2/file-upload", b"", "tid", "key", "application/json")
    assert h1["Authorization"] == "bhesignature tid"
    assert "Signature" in h1 and len(h1["Signature"]) > 0
    assert "RequestDate" in h1
    # same inputs within the same hour -> identical signature
    h2 = _bhce_headers("POST", "/api/v2/file-upload", b"", "tid", "key", "application/json")
    assert h1["Signature"] == h2["Signature"]
    # different body -> different signature
    h3 = _bhce_headers("POST", "/api/v2/file-upload", b"x", "tid", "key", "application/json")
    assert h3["Signature"] != h1["Signature"]


def test_find_zip_from_output(tmp_path):
    z = tmp_path / "bh.zip"
    z.write_bytes(b"PK\x03\x04")
    out = f"LDAP 10.0.0.1 389 DC [+] Compressing output into {z}"
    assert _find_zip(out) == str(z)
