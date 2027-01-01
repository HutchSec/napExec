"""napExec command-line interface and orchestration."""

from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import __version__, bloodhound
from .aggregator import Aggregator
from .config import Check, Phase, load_plan
from .models import Credential
from .report import print_console, write_all
from .runner import NxcRunner
from .safety import (
    count_hosts,
    normalize_targets,
    parse_lockout_threshold,
    spray_is_safe,
)

BANNER = r"""
                      ____confidential
 _ __   __ _ _ __   | ___|_  _____  ___
| '_ \ / _` | '_ \  |  _| \ \/ / _ \/ __|
| | | | (_| | |_) | | |___ >  <  __/ (__
|_| |_|\__,_| .__/  |_____/_/\_\___|\___|
            |_|   napExec v{ver} - NetExec automation
""".format(ver=__version__)


def _read_list_or_value(spec: str) -> tuple[str, int]:
    """Return (spec, count). If spec is a file, count its non-empty lines."""
    if spec and os.path.isfile(spec):
        with open(spec, encoding="utf-8", errors="replace") as fh:
            n = sum(1 for ln in fh if ln.strip() and not ln.startswith("#"))
        return spec, max(n, 1)
    return spec, 1


def _is_file(spec: str) -> bool:
    return bool(spec) and os.path.isfile(spec)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="napexec",
        description="napExec - run NetExec checks across every protocol and "
        "report what worked (valid logins, admin, vulns, loot).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"napExec {__version__}")

    tgt = p.add_argument_group("targets & credentials")
    tgt.add_argument("-t", "--targets", default=None,
                     help="target (IP/CIDR/host) or a file of targets (required to run)")
    tgt.add_argument("-u", "--username", default="", help="username or user file")
    tgt.add_argument("-p", "--password", default="", help="password or password file")
    tgt.add_argument("-H", "--hashes", default="", help="NT hash or hash file (PtH)")
    tgt.add_argument("-d", "--domain", default="", help="domain")
    tgt.add_argument("--local-auth", action="store_true", help="authenticate locally")
    tgt.add_argument("-k", "--kerberos", action="store_true", help="use Kerberos")
    tgt.add_argument("--dc-ip", default="", help="domain controller IP")

    plan = p.add_argument_group("plan")
    plan.add_argument("--checks", default=None, help="custom check-plan YAML")
    plan.add_argument("--phases", default=None,
                      help="comma-separated phases to run (default: all non-active)")
    plan.add_argument("--active", action="store_true",
                      help="enable LOUD phase (vuln checks, secrets dumping)")
    plan.add_argument("--list-phases", action="store_true", help="list phases and exit")

    bh = p.add_argument_group("bloodhound")
    bh.add_argument("--bloodhound", action="store_true",
                    help="collect BloodHound data (nxc) after authenticated phases")
    bh.add_argument("--dns-server", default="",
                    help="DNS server for collection (defaults to --dc-ip)")
    bh.add_argument("--bh-url", help="BloodHound CE base URL to auto-ingest into (optional)")
    bh.add_argument("--bh-token-id", help="BHCE API token id")
    bh.add_argument("--bh-token-key", help="BHCE API token key")

    safe = p.add_argument_group("safety")
    safe.add_argument("--max-passwords", type=int, default=0,
                      help="cap passwords/account for spray (0 = governed by policy)")
    safe.add_argument("--force", action="store_true",
                      help="override the lockout governor (dangerous)")
    safe.add_argument("--jitter", default="", help="nxc --jitter value between attempts")

    run = p.add_argument_group("execution")
    run.add_argument("--quick", action="store_true",
                     help="only test service auth/admin (spray phase); print to screen, "
                          "write no files")
    run.add_argument("--nxc-path", default="nxc", help="path to the nxc binary")
    run.add_argument("--threads", type=int, default=5, help="concurrent checks")
    run.add_argument("--timeout", type=int, default=300, help="per-check timeout (s)")
    run.add_argument("--workspace", default="default", help="nxc workspace to read")
    run.add_argument("--no-db", action="store_true", help="do not read nxc's SQLite DB")
    run.add_argument("--dry-run", action="store_true",
                     help="print the commands that would run, without running them")
    run.add_argument("-o", "--output", default="napexec-out", help="report output dir")
    run.add_argument("-q", "--quiet", action="store_true", help="suppress the banner")
    return p


def _expand_args(args: list[str], outdir: str) -> list[str]:
    return [a.replace("{outdir}", outdir) for a in args]


def _select_phases(plan, requested: str | None) -> list[Phase]:
    if not requested:
        return list(plan.phases)
    names = [n.strip() for n in requested.split(",") if n.strip()]
    chosen = []
    for n in names:
        ph = plan.phase(n)
        if ph is None:
            raise SystemExit(f"unknown phase: {n} (have: {', '.join(plan.phase_names())})")
        chosen.append(ph)
    return chosen


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    plan = load_plan(args.checks)

    if args.list_phases:
        for ph in plan.phases:
            flag = " [active]" if ph.active else ""
            creds = " [needs creds]" if ph.requires_creds else ""
            print(f"{ph.name}{flag}{creds}: {ph.description} ({len(ph.checks)} checks)")
        return 0

    if not args.targets:
        raise SystemExit("error: -t/--targets is required to run "
                         "(use --list-phases to inspect the plan)")

    if not args.quiet:
        print(BANNER, file=sys.stderr)

    # targets
    if _is_file(args.targets):
        with open(args.targets, encoding="utf-8", errors="replace") as fh:
            targets = normalize_targets(fh.readlines())
    else:
        targets = normalize_targets([args.targets])
    if not targets:
        raise SystemExit("no valid targets")

    # credentials
    secret = args.hashes or args.password
    secret_type = "hash" if args.hashes else "password"
    _, pw_count = _read_list_or_value(secret)
    if args.max_passwords > 0:
        pw_count = min(pw_count, args.max_passwords)
    have_creds = bool(args.username) and (bool(secret) or args.kerberos or args.local_auth)
    spray_cred = (
        Credential(args.username, secret, secret_type, args.domain, args.local_auth)
        if have_creds else None
    )
    single_cred = (
        spray_cred
        if (have_creds and not _is_file(args.username) and not _is_file(secret))
        else None
    )

    # --quick: only validate auth/admin across services, print to screen, no files
    if args.quick:
        if not have_creds:
            raise SystemExit("--quick validates credentials across services; "
                             "supply -u with -p/-H (or -k).")
        args.phases = "spray"
        args.bloodhound = False

    runner = NxcRunner(
        nxc_path=args.nxc_path,
        timeout=args.timeout,
        dc_ip=args.dc_ip,
        kerberos=args.kerberos,
        jitter=args.jitter,
        workspace=args.workspace,
        dry_run=args.dry_run,
    )

    if not args.dry_run and runner.resolve_binary() is None:
        print(f"[!] nxc binary not found: {args.nxc_path!r}. "
              f"Install NetExec or pass --nxc-path. (Use --dry-run to preview.)",
              file=sys.stderr)
        return 2

    if not args.quick:
        os.makedirs(args.output, exist_ok=True)
    out_desc = "screen only (quick)" if args.quick else f"{args.output}/"
    print(f"[*] targets={len(targets)} (~{count_hosts(targets)} hosts)  "
          f"creds={'yes' if have_creds else 'no'}  "
          f"output={out_desc}", file=sys.stderr)

    agg = Aggregator(workspace=args.workspace, use_db=not args.no_db and not args.quick)
    phases = _select_phases(plan, args.phases)

    for phase in phases:
        if phase.active and not args.active:
            print(f"[-] skipping active phase '{phase.name}' (pass --active to enable)",
                  file=sys.stderr)
            continue
        if phase.requires_creds and not have_creds:
            print(f"[-] skipping '{phase.name}' (no credentials supplied)", file=sys.stderr)
            continue

        # choose the credential(s) for this phase
        if phase.name == "spray":
            if not _governor_ok(phase, runner, targets, pw_count, args):
                continue
            creds_for_phase = [spray_cred]
            cos = True
        elif phase.requires_creds:
            discovered = agg.credential_valid()
            if discovered:
                creds_for_phase = [
                    Credential(c.username, c.secret, c.secret_type, c.domain, args.local_auth)
                    for c in discovered if c.secret_type == "password" or single_cred is None
                ] or [single_cred]
            elif single_cred is not None:
                creds_for_phase = [single_cred]
            else:
                print(f"[-] skipping '{phase.name}' "
                      f"(no validated single credential; supply one user/pass, not just files)",
                      file=sys.stderr)
                continue
            cos = False
        else:
            creds_for_phase = [None]
            cos = False

        _run_phase(phase, runner, targets, creds_for_phase, cos, agg, args)

    # BloodHound collection (after authenticated phases ran)
    if args.bloodhound and not args.dry_run:
        _run_bloodhound(agg, single_cred, targets, args)

    # enrich from nxc's own DB (skipped in quick mode), then report
    if not args.quick:
        agg.enrich_from_db()
    summary = agg.summary

    if args.dry_run:
        print("[*] dry-run complete (no checks executed).", file=sys.stderr)
    else:
        print_console(summary)
        if args.quick:
            print("\n[*] quick mode: screen only, no files written.", file=sys.stderr)
        else:
            written = write_all(summary, args.output)
            print(f"\n[*] reports written: {', '.join(os.path.basename(w) for w in written)} "
                  f"-> {args.output}/", file=sys.stderr)

    return 0


def _run_bloodhound(agg, single_cred, targets, args) -> None:
    # choose a usable credential: a validated password cred, else the single cred
    cred = None
    for ca in agg.credential_valid():
        if ca.secret_type == "password":
            cred = Credential(ca.username, ca.secret, "password", ca.domain, args.local_auth)
            break
    if cred is None:
        cred = single_cred
    if cred is None:
        print("[-] bloodhound: no usable single credential; skipping", file=sys.stderr)
        return
    dc = args.dc_ip or targets[0]
    zip_path = bloodhound.collect(
        dc=dc, cred=cred, outdir=args.output,
        dns_server=args.dns_server or args.dc_ip,
        nxc_path=args.nxc_path, kerberos=args.kerberos,
    )
    if zip_path and args.bh_url and args.bh_token_id and args.bh_token_key:
        bloodhound.upload_bhce(zip_path, args.bh_url, args.bh_token_id, args.bh_token_key)


def _governor_ok(phase, runner, targets, pw_count, args) -> bool:
    """Lockout governor gate for the spray phase."""
    if pw_count <= 1 or args.force:
        if args.force and pw_count > 1:
            print("[!] --force: skipping lockout governor", file=sys.stderr)
        return True
    if args.dry_run:
        print("[*] dry-run: skipping live lockout check", file=sys.stderr)
        return True

    # probe the password policy on the first target / DC
    probe_target = args.dc_ip or targets[0]
    probe = Check(id="pass_pol_probe", protocol="smb", kind="enum",
                  args=["-u", args.username if not _is_file(args.username) else "guest",
                        "-p", "", "--pass-pol"])
    res = runner.run(probe, probe_target, cred=None)
    info = parse_lockout_threshold(res.raw_output)
    safe, reason = spray_is_safe(pw_count, info)
    if safe:
        print(f"[*] lockout check OK: {reason}", file=sys.stderr)
        return True
    print(f"[!] REFUSING spray: {reason}", file=sys.stderr)
    print("    Re-run with fewer passwords, --max-passwords, or --force to override.",
          file=sys.stderr)
    return False


def _run_phase(phase, runner, targets, creds, cos, agg, args) -> None:
    tasks = []
    for check in phase.checks:
        if check.requires_creds and creds == [None]:
            continue
        expanded = Check(check.id, check.protocol, check.kind,
                         _expand_args(check.args, args.output), check.note)
        for cred in creds:
            for target in targets:
                tasks.append((expanded, target, cred))

    if args.dry_run:
        for check, target, cred in tasks:
            cmd = runner.build_command(check, target, cred, cos)
            print("  " + " ".join(c if c != "" else "''" for c in cmd))
        print(f"[dry-run] phase '{phase.name}': {len(tasks)} command(s)", file=sys.stderr)
        return

    print(f"[*] phase '{phase.name}': {len(tasks)} check(s)...", file=sys.stderr)
    done = 0
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {
            pool.submit(runner.run, check, target, cred, cos): check.id
            for (check, target, cred) in tasks
        }
        for fut in as_completed(futures):
            res = fut.result()
            res.phase = phase.name
            agg.add_result(res)
            done += 1
            for login in res.logins:
                tag = " (Pwn3d!)" if login.admin else ""
                print(f"    [+] {res.protocol} {login.hostname or login.ip} "
                      f"{login.domain}\\{login.username}{tag}", file=sys.stderr)
    print(f"[*] phase '{phase.name}' done ({done} checks).", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
