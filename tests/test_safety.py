from napexec.safety import (
    count_hosts,
    normalize_targets,
    parse_lockout_threshold,
    spray_is_safe,
)


def test_parse_threshold_number():
    info = parse_lockout_threshold("x Account Lockout Threshold: 5\n")
    assert info.threshold == 5
    assert info.known and not info.disabled


def test_parse_threshold_none():
    info = parse_lockout_threshold("Account Lockout Threshold: None")
    assert info.threshold == 0
    assert info.disabled


def test_parse_threshold_missing():
    info = parse_lockout_threshold("no policy here")
    assert info.threshold is None
    assert not info.known


def test_spray_single_always_safe():
    safe, _ = spray_is_safe(1, parse_lockout_threshold("nothing"))
    assert safe


def test_spray_unknown_multi_unsafe():
    safe, _ = spray_is_safe(5, parse_lockout_threshold("nothing"))
    assert not safe


def test_spray_within_budget():
    info = parse_lockout_threshold("Account Lockout Threshold: 5")
    assert spray_is_safe(3, info)[0] is True
    assert spray_is_safe(10, info)[0] is False


def test_spray_disabled_lockout():
    info = parse_lockout_threshold("Account Lockout Threshold: 0")
    assert spray_is_safe(50, info)[0] is True


def test_normalize_targets_strips_comments():
    assert normalize_targets(["# c", "10.0.0.1", "", "  host "]) == ["10.0.0.1", "host"]


def test_count_hosts_cidr():
    assert count_hosts(["10.0.0.0/30"]) == 4
    assert count_hosts(["host1", "host2"]) == 2
