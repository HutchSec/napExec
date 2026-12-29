"""Reporting: console summary + JSON / CSV / Markdown / HTML exports."""

from __future__ import annotations

import csv
import html
import json
import os
from datetime import datetime

from .aggregator import Summary

try:
    from rich.console import Console
    from rich.table import Table
    _RICH = True
except ImportError:  # pragma: no cover
    _RICH = False


# --- console ---------------------------------------------------------------

def print_console(summary: Summary) -> None:
    if _RICH:
        _print_rich(summary)
    else:
        _print_plain(summary)


def _print_rich(summary: Summary) -> None:
    console = Console()
    console.rule("[bold green]napExec results")
    console.print(
        f"Hosts touched: [bold]{len(summary.hosts)}[/]   "
        f"Valid creds: [bold green]{summary.valid_cred_count}[/]   "
        f"Admin: [bold red]{summary.admin_count}[/]   "
        f"Vulns: [bold yellow]{len(summary.vulns)}[/]   "
        f"Loot: [bold]{len(summary.loot)}[/]"
    )

    if summary.creds:
        table = Table(title="Valid credentials", show_lines=False)
        table.add_column("Credential", style="cyan", no_wrap=True)
        table.add_column("Protocols")
        table.add_column("Admin on", style="red")
        for ca in sorted(
            summary.creds.values(),
            key=lambda c: (len(c.admin_hosts()), len(c.all_hosts())),
            reverse=True,
        ):
            protos = ", ".join(sorted(ca.access.keys()))
            admins = ", ".join(sorted(ca.admin_hosts())) or "-"
            table.add_row(ca.label(), protos, admins)
        console.print(table)

    if summary.vulns:
        vt = Table(title="Vulnerability signals")
        vt.add_column("Check", style="yellow")
        vt.add_column("Host")
        vt.add_column("Detail")
        for f in summary.vulns:
            vt.add_row(f.check_id, f.hostname or f.ip, f.text)
        console.print(vt)

    if summary.loot:
        console.print(f"\n[bold]Loot / secrets ({len(summary.loot)}):[/]")
        for f in summary.loot[:40]:
            console.print(f"  [{f.check_id}] {f.hostname or f.ip}: {f.text}")

    if summary.errors:
        console.print(f"\n[dim]{len(summary.errors)} check error(s); see JSON report.[/]")


def _print_plain(summary: Summary) -> None:
    print("\n=== napExec results ===")
    print(
        f"Hosts: {len(summary.hosts)}  Valid creds: {summary.valid_cred_count}  "
        f"Admin: {summary.admin_count}  Vulns: {len(summary.vulns)}  "
        f"Loot: {len(summary.loot)}"
    )
    if summary.creds:
        print("\n-- Valid credentials --")
        for ca in summary.creds.values():
            admins = ", ".join(sorted(ca.admin_hosts())) or "-"
            print(f"  {ca.label():40} protos={','.join(sorted(ca.access))} admin={admins}")
    if summary.vulns:
        print("\n-- Vulnerability signals --")
        for f in summary.vulns:
            print(f"  [{f.check_id}] {f.hostname or f.ip}: {f.text}")
    if summary.loot:
        print("\n-- Loot / secrets --")
        for f in summary.loot[:40]:
            print(f"  [{f.check_id}] {f.hostname or f.ip}: {f.text}")


# --- structured exports ----------------------------------------------------

def _summary_dict(summary: Summary) -> dict:
    return {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "stats": {
            "hosts": len(summary.hosts),
            "valid_creds": summary.valid_cred_count,
            "admin": summary.admin_count,
            "vulns": len(summary.vulns),
            "loot": len(summary.loot),
        },
        "credentials": [
            {
                "label": ca.label(),
                "domain": ca.domain,
                "username": ca.username,
                "secret_type": ca.secret_type,
                "protocols": sorted(ca.access.keys()),
                "admin_on": sorted(ca.admin_hosts()),
                "hosts": sorted(ca.all_hosts()),
            }
            for ca in summary.creds.values()
        ],
        "vulns": [
            {"check": f.check_id, "host": f.hostname or f.ip, "detail": f.text}
            for f in summary.vulns
        ],
        "loot": [
            {"check": f.check_id, "host": f.hostname or f.ip, "detail": f.text}
            for f in summary.loot
        ],
        "errors": summary.errors,
        "db_errors": summary.db_errors,
    }


def write_json(summary: Summary, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(_summary_dict(summary), fh, indent=2)


def write_csv(summary: Summary, path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["credential", "protocol", "ip", "hostname", "admin"])
        for ca in summary.creds.values():
            for proto, entries in ca.access.items():
                for ip, host, admin in sorted(entries):
                    w.writerow([ca.label(), proto, ip, host, "YES" if admin else ""])


def write_markdown(summary: Summary, path: str) -> None:
    d = _summary_dict(summary)
    lines = [
        "# napExec report",
        "",
        f"_Generated {d['generated']}_",
        "",
        "## Summary",
        "",
        f"- Hosts touched: **{d['stats']['hosts']}**",
        f"- Valid credentials: **{d['stats']['valid_creds']}**",
        f"- Local-admin credentials: **{d['stats']['admin']}**",
        f"- Vulnerability signals: **{d['stats']['vulns']}**",
        f"- Loot / secrets: **{d['stats']['loot']}**",
        "",
    ]
    if d["credentials"]:
        lines += ["## Valid credentials", "", "| Credential | Protocols | Admin on |", "| --- | --- | --- |"]
        for c in d["credentials"]:
            lines.append(
                f"| `{c['label']}` | {', '.join(c['protocols'])} | "
                f"{', '.join(c['admin_on']) or '-'} |"
            )
        lines.append("")
    if d["vulns"]:
        lines += ["## Vulnerability signals", "", "| Check | Host | Detail |", "| --- | --- | --- |"]
        for v in d["vulns"]:
            lines.append(f"| {v['check']} | {v['host']} | {v['detail']} |")
        lines.append("")
    if d["loot"]:
        lines += ["## Loot / secrets", ""]
        for v in d["loot"]:
            lines.append(f"- `[{v['check']}]` {v['host']}: {v['detail']}")
        lines.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def write_html(summary: Summary, path: str) -> None:
    d = _summary_dict(summary)

    def esc(x: object) -> str:
        return html.escape(str(x))

    def rows(items, cols):
        return "\n".join(
            "<tr>" + "".join(f"<td>{esc(i[c])}</td>" for c in cols) + "</tr>"
            for i in items
        )

    cred_rows = "\n".join(
        "<tr>"
        f"<td><code>{esc(c['label'])}</code></td>"
        f"<td>{esc(', '.join(c['protocols']))}</td>"
        f"<td class='{'admin' if c['admin_on'] else ''}'>{esc(', '.join(c['admin_on']) or '-')}</td>"
        "</tr>"
        for c in d["credentials"]
    )
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>napExec report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; background:#0d1117; color:#e6edf3; margin:2rem; }}
  h1,h2 {{ color:#3fb950; }}
  table {{ border-collapse:collapse; width:100%; margin:1rem 0; }}
  th,td {{ border:1px solid #30363d; padding:.4rem .6rem; text-align:left; font-size:.9rem; }}
  th {{ background:#161b22; }}
  code {{ color:#58a6ff; }}
  .admin {{ color:#ff7b72; font-weight:bold; }}
  .stat {{ display:inline-block; margin-right:1.5rem; }}
  .stat b {{ color:#3fb950; font-size:1.3rem; }}
</style></head><body>
<h1>napExec report</h1>
<p><em>Generated {esc(d['generated'])}</em></p>
<p>
  <span class="stat">Hosts <b>{d['stats']['hosts']}</b></span>
  <span class="stat">Valid creds <b>{d['stats']['valid_creds']}</b></span>
  <span class="stat">Admin <b>{d['stats']['admin']}</b></span>
  <span class="stat">Vulns <b>{d['stats']['vulns']}</b></span>
  <span class="stat">Loot <b>{d['stats']['loot']}</b></span>
</p>
<h2>Valid credentials</h2>
<table><tr><th>Credential</th><th>Protocols</th><th>Admin on</th></tr>
{cred_rows or '<tr><td colspan=3>None</td></tr>'}
</table>
<h2>Vulnerability signals</h2>
<table><tr><th>Check</th><th>Host</th><th>Detail</th></tr>
{rows(d['vulns'], ['check','host','detail']) or '<tr><td colspan=3>None</td></tr>'}
</table>
<h2>Loot / secrets</h2>
<table><tr><th>Check</th><th>Host</th><th>Detail</th></tr>
{rows(d['loot'], ['check','host','detail']) or '<tr><td colspan=3>None</td></tr>'}
</table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def write_all(summary: Summary, outdir: str) -> list[str]:
    os.makedirs(outdir, exist_ok=True)
    written = []
    for name, fn in (
        ("napexec_report.json", write_json),
        ("napexec_report.csv", write_csv),
        ("napexec_report.md", write_markdown),
        ("napexec_report.html", write_html),
    ):
        p = os.path.join(outdir, name)
        fn(summary, p)
        written.append(p)
    return written
