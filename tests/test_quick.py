import pytest

from napexec.cli import build_parser, main


def test_quick_flag_parses():
    args = build_parser().parse_args(["-t", "10.0.0.1", "--quick", "-u", "a", "-p", "b"])
    assert args.quick is True


def test_quick_requires_creds():
    # --quick with no credentials should refuse early (before touching nxc)
    with pytest.raises(SystemExit):
        main(["-t", "10.0.0.1", "--quick", "-q"])
