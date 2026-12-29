"""Defensive reader for NetExec's SQLite workspace databases.

NetExec accumulates results in per-protocol SQLite databases under
~/.nxc/workspaces/<workspace>/<protocol>.db (older builds: ~/.cme/). The schema
has changed across releases, so every read here introspects the tables and
columns first and tolerates anything missing. This is *enrichment only* - the
tool is fully functional from stdout parsing alone if the DB is absent.
"""

from __future__ import annotations

import glob
import os
import sqlite3
from dataclasses import dataclass


@dataclass
class DbCred:
    protocol: str
    domain: str
    username: str
    secret: str
    credtype: str


@dataclass
class DbAdmin:
    protocol: str
    ip: str
    hostname: str
    domain: str
    username: str


def _candidate_roots() -> list[str]:
    home = os.path.expanduser("~")
    return [
        os.path.join(home, ".nxc", "workspaces"),
        os.path.join(home, ".cme", "workspaces"),
    ]


def find_workspace_dbs(workspace: str = "default") -> list[str]:
    dbs: list[str] = []
    for root in _candidate_roots():
        ws = os.path.join(root, workspace)
        if os.path.isdir(ws):
            dbs.extend(sorted(glob.glob(os.path.join(ws, "*.db"))))
    return dbs


def _columns(conn: sqlite3.Connection, table: str) -> list[str]:
    try:
        cur = conn.execute(f"PRAGMA table_info({table})")
        return [row[1] for row in cur.fetchall()]
    except sqlite3.Error:
        return []


def _tables(conn: sqlite3.Connection) -> list[str]:
    try:
        cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        return [row[0] for row in cur.fetchall()]
    except sqlite3.Error:
        return []


def _pick(cols: list[str], *candidates: str) -> str | None:
    low = {c.lower(): c for c in cols}
    for cand in candidates:
        if cand.lower() in low:
            return low[cand.lower()]
    return None


class NxcDbHarvester:
    """Best-effort harvest of creds and admin relations from nxc DBs."""

    def __init__(self, workspace: str = "default"):
        self.workspace = workspace
        self.creds: list[DbCred] = []
        self.admins: list[DbAdmin] = []
        self.errors: list[str] = []

    def harvest(self) -> "NxcDbHarvester":
        for db_path in find_workspace_dbs(self.workspace):
            proto = os.path.splitext(os.path.basename(db_path))[0]
            try:
                conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            except sqlite3.Error as e:
                self.errors.append(f"{db_path}: {e}")
                continue
            try:
                self._harvest_conn(conn, proto)
            except sqlite3.Error as e:
                self.errors.append(f"{db_path}: {e}")
            finally:
                conn.close()
        return self

    def _harvest_conn(self, conn: sqlite3.Connection, proto: str) -> None:
        tables = {t.lower(): t for t in _tables(conn)}

        # --- credentials: table "users" (or "credentials") ---
        users_tbl = tables.get("users") or tables.get("credentials")
        host_by_id: dict[int, tuple[str, str, str]] = {}
        hosts_tbl = tables.get("hosts") or tables.get("computers")
        if hosts_tbl:
            hcols = _columns(conn, hosts_tbl)
            id_c = _pick(hcols, "id")
            ip_c = _pick(hcols, "ip", "host")
            name_c = _pick(hcols, "hostname", "name")
            dom_c = _pick(hcols, "domain")
            if id_c and ip_c:
                sel = [id_c, ip_c, name_c or id_c, dom_c or id_c]
                for row in conn.execute(f"SELECT {','.join(sel)} FROM {hosts_tbl}"):
                    host_by_id[row[0]] = (row[1], row[2], row[3])

        if users_tbl:
            cols = _columns(conn, users_tbl)
            user_c = _pick(cols, "username", "user")
            pass_c = _pick(cols, "password", "secret")
            dom_c = _pick(cols, "domain")
            type_c = _pick(cols, "credtype", "credType", "type")
            if user_c:
                sel = [c for c in (dom_c, user_c, pass_c, type_c) if c]
                for row in conn.execute(f"SELECT {','.join(sel)} FROM {users_tbl}"):
                    d = dict(zip(sel, row))
                    self.creds.append(
                        DbCred(
                            protocol=proto,
                            domain=(d.get(dom_c) or "") if dom_c else "",
                            username=d.get(user_c) or "",
                            secret=(d.get(pass_c) or "") if pass_c else "",
                            credtype=(d.get(type_c) or "") if type_c else "",
                        )
                    )

        # --- admin relations: table "admin_relations" ---
        adm_tbl = tables.get("admin_relations")
        if adm_tbl and users_tbl:
            acols = _columns(conn, adm_tbl)
            uid_c = _pick(acols, "userid", "user_id")
            hid_c = _pick(acols, "hostid", "host_id")
            ucols = _columns(conn, users_tbl)
            uid_pk = _pick(ucols, "id")
            uname_c = _pick(ucols, "username", "user")
            udom_c = _pick(ucols, "domain")
            if uid_c and hid_c and uid_pk and uname_c:
                user_rows = {}
                sel = [uid_pk, uname_c] + ([udom_c] if udom_c else [])
                for row in conn.execute(f"SELECT {','.join(sel)} FROM {users_tbl}"):
                    user_rows[row[0]] = (row[1], row[2] if udom_c else "")
                for uid, hid in conn.execute(
                    f"SELECT {uid_c},{hid_c} FROM {adm_tbl}"
                ):
                    uname, udom = user_rows.get(uid, ("", ""))
                    ip, hname, hdom = host_by_id.get(hid, ("", "", ""))
                    self.admins.append(
                        DbAdmin(
                            protocol=proto,
                            ip=ip,
                            hostname=hname,
                            domain=udom or hdom,
                            username=uname,
                        )
                    )
