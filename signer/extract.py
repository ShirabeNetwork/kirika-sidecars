#!/usr/bin/env python3
# Copyright (c) 2026 ShirabeNetwork. All rights reserved. See LICENSE.
"""CI step: fetch a Tor Expert Bundle release, verify Tor's OpenPGP
signatures, pull out the files Kirika ships and describe them for the
signer (`pending.txt`). Holds no signing or netcup credential: the only
token it may see is the workflow's own read-only GITHUB_TOKEN, used to ask
whether a release / artifact for the version already exists.

    python3 -I signer/extract.py --out out [--version 16.0.1] [--skip-if-done]

Writes `out/` (artifact contents) and, when GITHUB_OUTPUT is set, the
outputs `version`, `artifact` and `skip`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import tor_bundle as tb  # noqa: E402


def gh_json(path: str):
    token = os.environ.get("GITHUB_TOKEN", "")
    req = urllib.request.Request("https://api.github.com" + path, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": tb.USER_AGENT,
        "X-GitHub-Api-Version": "2022-11-28",
    })
    if token:
        req.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def already_done(repo: str, version: str) -> str | None:
    """A release tag `tor-<version>-*` or a live artifact `tor-pending-<version>`."""
    for rel in gh_json(f"/repos/{repo}/releases?per_page=100"):
        if rel.get("tag_name", "").startswith(f"tor-{version}-"):
            return f"release {rel['tag_name']}"
    arts = gh_json(f"/repos/{repo}/actions/artifacts?per_page=100&name=tor-pending-{version}")
    for a in arts.get("artifacts", []):
        if not a.get("expired"):
            return f"artifact {a['id']}"
    return None


def probe_versions(bundle: Path, work: Path) -> tuple[str, str]:
    """Run the Linux build's tor / lyrebird with --version (CI runner only)."""
    members = ["tor/tor", "tor/libevent-2.1.so.7", "tor/libssl.so.3", "tor/libcrypto.so.3",
               "tor/pluggable_transports/lyrebird"]
    got = tb.extract(bundle, members, work)
    env = {"PATH": "/usr/bin:/bin", "LD_LIBRARY_PATH": str(work / "tor")}
    out = subprocess.run([str(got["tor/tor"]), "--version"], env=env, capture_output=True,
                         text=True, timeout=60, check=True).stdout
    m = re.search(r"^Tor version ([0-9][0-9A-Za-z.-]*?)\.?(?: \(|$)", out, re.M)
    lout = subprocess.run([str(got["tor/pluggable_transports/lyrebird"]), "-version"], env=env,
                          capture_output=True, text=True, timeout=60, check=True).stdout
    lm = re.search(r"^lyrebird ([0-9][0-9A-Za-z.-]*)", lout, re.M)
    if not m or not lm:
        raise tb.VerifyError(f"cannot read versions: {out!r} {lout!r}")
    return m.group(1), lm.group(1)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--work", type=Path, default=Path("work"))
    ap.add_argument("--version", default="", help="Expert Bundle version (default: newest complete)")
    ap.add_argument("--skip-if-done", action="store_true",
                    help="exit quietly when a release or live artifact for the version exists")
    a = ap.parse_args()

    version = a.version.strip() or tb.latest_complete(probe=True)
    if not tb.VERSION_RE.match(version):
        raise SystemExit(f"bad version {version!r}")
    gh_out = os.environ.get("GITHUB_OUTPUT")

    def output(**kv):
        if gh_out:
            with open(gh_out, "a") as f:
                for k, v in kv.items():
                    f.write(f"{k}={v}\n")

    repo = os.environ.get("GITHUB_REPOSITORY", "ShirabeNetwork/kirika-sidecars")
    if a.skip_if_done:
        done = already_done(repo, version)
        if done:
            tb.log(f"Expert Bundle {version}: already handled ({done}); nothing to do")
            output(version=version, skip="true")
            return 0

    v = tb.fetch_verified(version, list(tb.PLATFORMS) + [tb.PROBE_PLATFORM], a.work / "dl")
    tor_v, lyre_v = probe_versions(v.tarballs[tb.PROBE_PLATFORM], a.work / "probe")
    tb.log(f"tor {tor_v}, lyrebird {lyre_v}")

    a.out.mkdir(parents=True, exist_ok=False)
    files = []
    for plat, wanted in tb.PLATFORMS.items():
        got = tb.extract(v.tarballs[plat], [w.path for w in wanted], a.out / plat)
        for w in wanted:
            p = got[w.path]
            files.append(tb.PendingFile(plat, w.path, tb.sha256_file(p), p.stat().st_size,
                                        w.exec, w.sign_id))
        lic = tb.extract(v.tarballs[plat], tb.license_members(v.tarballs[plat]),
                         a.work / "lic" / plat)
        for name, p in lic.items():
            dst = a.out / "licenses" / plat / Path(name).name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(p.read_bytes())
    pending = tb.Pending(
        upstream=[("tor-expert-bundle", version), ("tor", tor_v), ("lyrebird", lyre_v)],
        bundles={p: (v.tarballs[p].name, v.tarball_sha256[p]) for p in tb.PLATFORMS},
        files=files,
    )
    tb.write_pending(pending, a.out / "pending.txt")
    tb.log((a.out / "pending.txt").read_text())
    output(version=version, artifact=f"tor-pending-{version}", skip="false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
