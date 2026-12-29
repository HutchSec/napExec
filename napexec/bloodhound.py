"""BloodHound collection and (optional) auto-ingest.

`collect()` runs NetExec's BloodHound collector against the DC and drops the
resulting ZIP into the report directory. `upload_bhce()` optionally pushes that
ZIP into a BloodHound Community Edition instance via its file-upload API.

The upload path is EXPERIMENTAL — the BHCE API signature scheme and endpoints
can shift between releases. It fails gracefully and tells you to import
manually if anything goes wrong; collection itself does not depend on it.
"""

from __future__ import annotations

import argparse
import base64
import glob
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone

from . import __version__
from .models import Credential

ZIP_RE = re.compile(r"(\S+\.zip)")


def collect(
    dc: str,
    cred: Credential,
    outdir: str,
    dns_server: str = "",
    collection: str = "All",
    nxc_path: str = "nxc",
    kerberos: bool = False,
    timeout: int = 900,
) -> str | None:
    """Run nxc's BloodHound collector; return the path of the ZIP copied to outdir."""
    cmd = [nxc_path, "ldap", dc] + cred.nxc_flags()
    if kerberos:
        cmd += ["-k"]
    cmd += ["--bloodhound", "-c", collection]
    if dns_server:
        cmd += ["--dns-server", dns_server]

    print("[*] bloodhound: " + " ".join(cmd), file=sys.stderr)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        print(f"[!] nxc not found: {nxc_path}", file=sys.stderr)
        return None
    except subprocess.TimeoutExpired:
        print("[!] bloodhound collection timed out", file=sys.stderr)
        return None

    output = (proc.stdout or "") + (proc.stderr or "")
    zip_path = _find_zip(output)
    if not zip_path:
        print("[!] could not locate a BloodHound ZIP in nxc output. "
              "Check ~/.nxc/logs/ for the collected data.", file=sys.stderr)
        return None

    os.makedirs(outdir, exist_ok=True)
    dest = os.path.join(outdir, os.path.basename(zip_path))
    try:
        shutil.copy2(zip_path, dest)
    except OSError as e:
        print(f"[!] found {zip_path} but could not copy it: {e}", file=sys.stderr)
        return zip_path
    print(f"[+] BloodHound data: {dest}", file=sys.stderr)
    return dest


def _find_zip(output: str) -> str | None:
    for line in output.splitlines():
        if ".zip" in line:
            m = ZIP_RE.search(line)
            if m and m.group(1).endswith(".zip"):
                cand = m.group(1)
                if os.path.exists(cand):
                    return cand
    # fall back to newest zip under ~/.nxc/logs
    for root in (os.path.expanduser("~/.nxc/logs"), os.path.expanduser("~/.cme/logs")):
        zips = sorted(glob.glob(os.path.join(root, "*.zip")), key=os.path.getmtime)
        if zips:
            return zips[-1]
    return None


# --- BloodHound CE upload (experimental) -----------------------------------

def _bhce_headers(method: str, uri: str, body: bytes, token_id: str, token_key: str,
                  content_type: str) -> dict[str, str]:
    """Build BHCE signed-request headers (bhesignature scheme)."""
    now = datetime.now(timezone.utc).astimezone()
    rfc3339 = now.isoformat()

    digester = hmac.new(token_key.encode(), None, hashlib.sha256)
    digester.update(f"{method}{uri}".encode())
    digester = hmac.new(digester.digest(), None, hashlib.sha256)
    digester.update(rfc3339[:13].encode())
    digester = hmac.new(digester.digest(), None, hashlib.sha256)
    if body:
        digester.update(body)
    signature = base64.b64encode(digester.digest()).decode()

    return {
        "User-Agent": f"napexec/{__version__}",
        "Authorization": f"bhesignature {token_id}",
        "RequestDate": rfc3339,
        "Signature": signature,
        "Content-Type": content_type,
    }


def _bhce_request(url: str, method: str, uri: str, token_id: str, token_key: str,
                  body: bytes = b"", content_type: str = "application/json") -> dict:
    headers = _bhce_headers(method, uri, body, token_id, token_key, content_type)
    req = urllib.request.Request(url.rstrip("/") + uri, data=body or None,
                                 headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 (user-provided URL)
        raw = resp.read()
    return json.loads(raw) if raw else {}


def upload_bhce(zip_path: str, url: str, token_id: str, token_key: str) -> bool:
    """Best-effort upload of a collection ZIP into BloodHound CE. Returns success."""
    try:
        start = _bhce_request(url, "POST", "/api/v2/file-upload", token_id, token_key)
        job_id = start.get("data", {}).get("id")
        if job_id is None:
            print("[!] BHCE did not return an upload job id; import the ZIP manually.",
                  file=sys.stderr)
            return False
        with open(zip_path, "rb") as fh:
            data = fh.read()
        _bhce_request(url, "POST", f"/api/v2/file-upload/{job_id}", token_id, token_key,
                      body=data, content_type="application/zip")
        _bhce_request(url, "POST", f"/api/v2/file-upload/{job_id}/end", token_id, token_key)
        print(f"[+] uploaded to BloodHound CE (job {job_id}); ingest runs server-side.",
              file=sys.stderr)
        return True
    except Exception as e:  # noqa: BLE001 - never let upload break the run
        print(f"[!] BHCE upload failed ({type(e).__name__}: {e}). "
              f"Import {zip_path} manually in the BloodHound UI.", file=sys.stderr)
        return False


# --- standalone CLI --------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="napexec-bloodhound",
        description="Collect BloodHound data via nxc and optionally ingest into BHCE.",
    )
    p.add_argument("--version", action="version", version=f"napExec {__version__}")
    p.add_argument("--dc", required=True, help="domain controller (FQDN recommended)")
    p.add_argument("-u", "--username", required=True)
    p.add_argument("-p", "--password", default="")
    p.add_argument("-H", "--hashes", default="")
    p.add_argument("-d", "--domain", default="")
    p.add_argument("-k", "--kerberos", action="store_true")
    p.add_argument("--dns-server", default="", help="DNS server (usually the DC IP)")
    p.add_argument("-c", "--collection", default="All", help="nxc collection method")
    p.add_argument("--nxc-path", default="nxc")
    p.add_argument("-o", "--output", default="napexec-out")
    p.add_argument("--bh-url", help="BloodHound CE base URL (enables upload)")
    p.add_argument("--bh-token-id", help="BHCE API token id")
    p.add_argument("--bh-token-key", help="BHCE API token key")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cred = Credential(
        args.username,
        args.hashes or args.password,
        "hash" if args.hashes else "password",
        args.domain,
    )
    zip_path = collect(
        dc=args.dc, cred=cred, outdir=args.output, dns_server=args.dns_server,
        collection=args.collection, nxc_path=args.nxc_path, kerberos=args.kerberos,
    )
    if not zip_path:
        return 1
    if args.bh_url and args.bh_token_id and args.bh_token_key:
        upload_bhce(zip_path, args.bh_url, args.bh_token_id, args.bh_token_key)
    return 0


if __name__ == "__main__":
    sys.exit(main())
