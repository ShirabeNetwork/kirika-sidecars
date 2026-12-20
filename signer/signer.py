#!/usr/bin/env python3
# Copyright (c) 2026 ShirabeNetwork. All rights reserved. See LICENSE.
"""Kirika sidecar signer (runs on the signing host as the unprivileged
account `kirika-sign`; see docs/deploy.md).

    signer.py run                      # timer entry point
    signer.py build --version 16.0.1   # build a draft locally (no publish)
    signer.py publish [--tag TAG]      # sign the manifests of a draft and publish it
    signer.py status

`run`: take the newest `tor-pending-<version>` artifact produced by the
extract-tor workflow on `main`, re-download the Expert Bundle from
dist.torproject.org and verify Tor's OpenPGP signatures *here* (the artifact
only says which version; its bytes must equal what we verified), re-sign the
macOS tor / libevent / lyrebird with the Developer ID (hardened runtime) via
rcodesign, notarize them, write and sign the legacy, v2 and bridge manifests
with the signing host's Ed25519 key (`secrets/manifest-ed25519.key`, or
KIRIKA_MANIFEST_KEY) and publish everything as a GitHub release. Without a
manifest key the run stops at an unsigned draft in the work directory and
publishes nothing.

Secrets are only ever passed to tools as *paths* (rcodesign, openssl) or, for
the GitHub token, read into memory and sent as an Authorization header to
api.github.com / uploads.github.com. Nothing here prints them.

Exit codes: 0 done / nothing to do, 1 failure, 3 GitHub rejected the token
(401/403; the unit's OnFailure= runs kirika-sign-expiry.service, which mails
through ops-alert).
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import tor_bundle as tb  # noqa: E402

TEAM_ID = "745ZV5NNK8"
WORKFLOW_PATH = ".github/workflows/extract-tor.yml"
MAX_ARTIFACT = 400 * 1024 * 1024
API = "https://api.github.com"
UPLOADS = "https://uploads.github.com"


class AuthError(Exception):
    """GitHub answered 401/403."""


# --------------------------------------------------------------------------
# Configuration


class Config:
    def __init__(self, a: argparse.Namespace):
        env = os.environ.get
        self.repo = a.repo or env("KIRIKA_SIGNER_REPO", "ShirabeNetwork/kirika-sidecars")
        self.work = Path(a.workdir or env("KIRIKA_SIGNER_WORKDIR", "/var/lib/kirika-sidecars-signer"))
        secrets = Path(env("KIRIKA_SIGNER_SECRETS", "/home/kirika-sign/secrets"))
        self.token_file = secrets / "github-token"
        self.devid_key = secrets / "devid.key"
        self.devid_cer = secrets / "devid.cer"
        self.notary_key = secrets / "notary-api-key.json"
        # The manifest signing key lives next to the other secrets
        # (secrets/manifest-ed25519.key, Ed25519 PEM, generated on the
        # signing host and never copied off it): fully automatic signing.
        # KIRIKA_MANIFEST_KEY / --manifest-key override the path; an empty
        # KIRIKA_MANIFEST_KEY with no default file means "no key" (drafts
        # stay unsigned; `publish --signature` signs elsewhere).
        default_key = secrets / "manifest-ed25519.key"
        mk = a.manifest_key if getattr(a, "manifest_key", None) else env("KIRIKA_MANIFEST_KEY", "")
        if mk:
            self.manifest_key = Path(mk)
        elif default_key.is_file():
            self.manifest_key = default_key
        else:
            self.manifest_key = None
        self.manifest_pub = (env("KIRIKA_MANIFEST_PUBKEY", "") or "").strip().lower() or None
        days = env("KIRIKA_MANIFEST_EXPIRES_DAYS", "")
        self.expires_days = int(days) if days else None
        self.rcodesign = env("KIRIKA_RCODESIGN", "/usr/local/bin/rcodesign")

    @property
    def drafts(self) -> Path:
        return self.work / "drafts"

    @property
    def state_file(self) -> Path:
        return self.work / "state.json"


def load_state(cfg: Config) -> dict:
    try:
        return json.loads(cfg.state_file.read_text())
    except FileNotFoundError:
        return {"last_manifest_version": 0, "last_bundle": None, "processed_artifacts": [],
                "published": []}


def save_state(cfg: Config, st: dict) -> None:
    tmp = cfg.state_file.with_suffix(".tmp")
    tmp.write_text(json.dumps(st, indent=2) + "\n")
    tmp.replace(cfg.state_file)


# --------------------------------------------------------------------------
# GitHub


class GitHub:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.repo = cfg.repo

    def _req(self, method: str, url: str, body: bytes | None = None,
             ctype: str = "application/json", accept: str = "application/vnd.github+json",
             max_bytes: int = 16 * 1024 * 1024, timeout: int = 120) -> tuple[int, bytes]:
        req = urllib.request.Request(url, data=body, method=method, headers={
            "Accept": accept, "User-Agent": tb.USER_AGENT, "X-GitHub-Api-Version": "2022-11-28",
        })
        if body is not None:
            req.add_header("Content-Type", ctype)
        # Unredirected: never forwarded to the blob storage a download
        # redirects to.
        token = self.cfg.token_file.read_text().strip()
        req.add_unredirected_header("Authorization", "Bearer " + token)
        del token
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = r.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise tb.VerifyError(f"{method} {url}: response too large")
                return r.status, data
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise AuthError(f"GitHub {method} {urllib.parse.urlsplit(url).path}: HTTP {e.code}")
            if e.code == 404:
                return 404, b""
            raise tb.VerifyError(f"GitHub {method} {url}: HTTP {e.code} {e.read(2000)!r}")

    def get(self, path: str):
        code, data = self._req("GET", API + path)
        return None if code == 404 else json.loads(data)

    def send(self, method: str, path: str, obj: dict):
        _, data = self._req(method, API + path, json.dumps(obj).encode())
        return json.loads(data) if data else None

    def delete(self, path: str) -> None:
        self._req("DELETE", API + path)

    def download(self, path: str, max_bytes: int) -> bytes:
        _, data = self._req("GET", API + path, max_bytes=max_bytes, timeout=1800)
        return data

    def upload_asset(self, release_id: int, name: str, data: bytes) -> dict:
        url = f"{UPLOADS}/repos/{self.repo}/releases/{release_id}/assets?" + \
            urllib.parse.urlencode({"name": name})
        _, resp = self._req("POST", url, data, ctype="application/octet-stream", timeout=1800)
        return json.loads(resp)


def pending_candidates(gh: GitHub, st: dict) -> list[dict]:
    """Live tor-pending-* artifacts from extract-tor runs on main (event
    schedule / workflow_dispatch) in this repository, newest first."""
    out = []
    arts = gh.get(f"/repos/{gh.repo}/actions/artifacts?per_page=100") or {}
    for a in arts.get("artifacts", []):
        m = re.fullmatch(r"tor-pending-([0-9.]+)", a.get("name", ""))
        if not m or a.get("expired") or not tb.VERSION_RE.match(m.group(1)):
            continue
        run = gh.get(f"/repos/{gh.repo}/actions/runs/{a['workflow_run']['id']}")
        if not run:
            continue
        ok = (run.get("path") == WORKFLOW_PATH and run.get("head_branch") == "main"
              and run.get("event") in ("schedule", "workflow_dispatch")
              and run.get("conclusion") == "success"
              and (run.get("head_repository") or {}).get("full_name") == gh.repo)
        if not ok:
            tb.log(f"ignoring artifact {a['id']} ({a['name']}): run provenance "
                   f"{run.get('path')} {run.get('event')} {run.get('head_branch')}")
            continue
        out.append({"id": a["id"], "version": m.group(1), "created": a.get("created_at", ""),
                    "run": run["id"], "size": a.get("size_in_bytes", 0)})
    out.sort(key=lambda x: (tb.version_key(x["version"]), x["created"]), reverse=True)
    return out


def fetch_artifact(gh: GitHub, art: dict, dest: Path) -> Path:
    if art["size"] > MAX_ARTIFACT:
        raise tb.VerifyError(f"artifact {art['id']} too large")
    data = gh.download(f"/repos/{gh.repo}/actions/artifacts/{art['id']}/zip", MAX_ARTIFACT)
    shutil.rmtree(dest, ignore_errors=True)
    dest.mkdir(parents=True)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for info in z.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if not tb._safe_rel(name) or (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise tb.VerifyError(f"artifact entry {name!r} refused")
            p = dest / name
            p.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, open(p, "wb") as f:
                shutil.copyfileobj(src, f)
    return dest


# --------------------------------------------------------------------------
# Build: verify, re-sign, notarize, manifest draft


def run_tool(args: list[str], log_file: Path, timeout: int, stdout_only: bool = False) -> str:
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": os.environ.get("HOME", "/nonexistent"),
           "LANG": "C.UTF-8"}
    r = subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout)
    with open(log_file, "a") as f:
        f.write(f"$ {Path(args[0]).name} {args[1]}\n{r.stdout}{r.stderr}\n[exit {r.returncode}]\n")
    if r.returncode != 0:
        tail = (r.stdout + r.stderr).strip().splitlines()[-15:]
        raise tb.VerifyError(f"{Path(args[0]).name} {args[1]} failed ({r.returncode}):\n" + "\n".join(tail))
    return r.stdout if stdout_only else r.stdout + r.stderr


def rcodesign_sign(cfg: Config, src: Path, dst: Path, ident: str, log_file: Path) -> None:
    run_tool([cfg.rcodesign, "sign",
              "--pem-file", str(cfg.devid_key),
              "--certificate-der-file", str(cfg.devid_cer),
              "--code-signature-flags", "runtime",
              "--for-notarization",
              "--binary-identifier", ident,
              str(src), str(dst)], log_file, 600)
    info = run_tool([cfg.rcodesign, "print-signature-info", str(dst)], log_file, 120)
    if TEAM_ID not in info or "runtime" not in info:
        raise tb.VerifyError(f"{dst.name}: signature lacks team {TEAM_ID} or runtime flag")


def notarize(cfg: Config, files: list[tuple[str, Path]], draft: Path, log_file: Path) -> str:
    zpath = draft / "notarize.zip"
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for arc, p in files:
            info = zipfile.ZipInfo(arc, date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = (0o100755 << 16)
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, p.read_bytes())
    out = run_tool([cfg.rcodesign, "notary-submit", "--api-key-file", str(cfg.notary_key),
                    "--wait", "--max-wait-seconds", "3600", str(zpath)], log_file, 4000)
    ids = re.findall(r"submission ID: ([0-9a-f-]{36})", out)
    if not ids or not re.search(r"\bAccepted\b", out):
        raise tb.VerifyError("notarization did not report Accepted; see " + str(log_file))
    sub = ids[-1]
    nlog = run_tool([cfg.rcodesign, "notary-log", "--api-key-file", str(cfg.notary_key), sub],
                    log_file, 600, stdout_only=True)
    (draft / "notary-log.json").write_text(nlog)
    zpath.unlink()
    return sub


def asset_names(files: list[tb.PendingFile]) -> dict[tuple[str, str], str]:
    """Keep the Windows .exe names stable and share only identical GeoIP data."""
    names = {}
    seen = {}
    for f in files:
        base = Path(f.path).name
        shared = f.path in ("data/geoip", "data/geoip6")
        name = base if shared or f.platform == "windows-x86_64" else f"{f.platform}-{base}"
        if name in seen and (not shared or seen[name] != (f.path, f.sha256, f.size)):
            raise tb.VerifyError(f"asset name collision: {name}")
        seen[name] = (f.path, f.sha256, f.size)
        names[(f.platform, f.path)] = name
    return names


MANIFEST_PATH_RE = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+){0,7}")
# Shipped clients reject the entire document on an unknown platform.
MANIFEST_PLATFORMS = {
    "manifest": ("macos-aarch64", "macos-x86_64", "windows-x86_64"),
    "manifest-v2": tuple(tb.PLATFORMS),
}


def write_manifests(cfg: Config, tag: str, version: int, upstream, files, names,
                    notes: list[str]) -> dict[str, bytes]:
    header = ["kirika-sidecar-manifest",
              "# Kirika sidecar manifest; format: Kirika crates/connection/tor/docs/design.md §3",
              f"version {version}"]
    if cfg.expires_days:
        header.append(f"expires {int(time.time()) + cfg.expires_days * 86400}")
    header += ["sidecar tor", "upstream " + " ".join(f"{n} {v}" for n, v in upstream)]
    header += [f"# {n}" for n in notes]
    base = f"https://github.com/{cfg.repo}/releases/download/{tag}/"
    sections = {plat: [f"platform {plat}"] for plat in tb.PLATFORMS}
    for f in files:
        if not MANIFEST_PATH_RE.fullmatch(f.path) or f.size < 1:
            raise tb.VerifyError(f"manifest: bad entry {f.path}")
        url = base + names[(f.platform, f.path)]
        sections[f.platform].append(f"file {f.path} {f.sha256} {f.size} {url}{' exec' if f.exec else ''}")
    manifests = {}
    for name, platforms in MANIFEST_PLATFORMS.items():
        lines = header + [line for plat in platforms for line in sections[plat]]
        text = ("\n".join(lines) + "\n").encode()
        if len(text) > 64 * 1024:
            raise tb.VerifyError(f"{name} larger than 64 KiB")
        manifests[name] = text
    return manifests


def tor_source(tor_v: str, dest: Path) -> Path:
    """The tor source release (GPL corresponding source), checked against the
    `.sha256sum` published next to it (TLS-authenticated only)."""
    name = f"tor-{tor_v}.tar.gz"
    for base in ("https://dist.torproject.org/", "https://archive.torproject.org/tor-package-archive/"):
        try:
            data = tb.http_get(base + name, tb.MAX_BUNDLE, timeout=600)
            want = tb.http_get(base + name + ".sha256sum", tb.MAX_SMALL).decode().split()[0]
        except (urllib.error.URLError, tb.VerifyError) as e:
            tb.log(f"tor source not at {base}: {e}")
            continue
        if hashlib.sha256(data).hexdigest() != want:
            raise tb.VerifyError(f"{name}: sha256 does not match {base}{name}.sha256sum")
        (dest / name).write_bytes(data)
        return dest / name
    raise tb.VerifyError(f"could not fetch {name}")


def bridge_catalog(verified: tb.Verified, serial: int, work: Path) -> bytes:
    """Only Tor Browser's public defaults from the OpenPGP-verified Expert Bundle."""
    import ipaddress
    if not tb.VERSION_RE.fullmatch(verified.version) or not 1 <= serial < 2**63:
        raise tb.VerifyError("invalid bridge catalog version")
    member = "tor/pluggable_transports/pt_config.json"
    bundle = verified.tarballs["macos-aarch64"]
    if tb.sha256_file(bundle) != verified.tarball_sha256["macos-aarch64"]:
        raise tb.VerifyError("Expert Bundle changed after verification")
    path = tb.extract(bundle, [member], work)[member]
    if path.stat().st_size > tb.MAX_SMALL:
        raise tb.VerifyError("oversized transport config")
    try:
        defaults = json.loads(path.read_bytes())["bridges"]["obfs4"]
    except (ValueError, KeyError, TypeError) as e:
        raise tb.VerifyError("missing or malformed Tor Browser obfs4 defaults") from e
    if not isinstance(defaults, list) or not 1 <= len(defaults) <= 256:
        raise tb.VerifyError("invalid default obfs4 bridge count")
    lines = ["kirika-tor-bridges-manifest", f"version {serial}",
             f"upstream tor-expert-bundle {verified.version}"]
    seen = set()
    for entry in defaults:
        if not isinstance(entry, str) or len(entry) > 2048:
            raise tb.VerifyError("invalid obfs4 entry")
        match = re.fullmatch(
            r"obfs4 +([0-9.]+|\[[0-9A-Fa-f:]+\]):([0-9]{1,5}) +([a-fA-F0-9]{40})"
            r" +cert=[A-Za-z0-9+/]+={0,2} +iat-mode=[012]", entry)
        if not match:
            raise tb.VerifyError("unexpected Tor Browser obfs4 syntax")
        addr = ipaddress.ip_address(match[1].strip("[]"))
        if not addr.is_global or addr.is_multicast or not 1 <= int(match[2]) <= 65535:
            raise tb.VerifyError("invalid public obfs4 endpoint")
        identifier = "obfs4-" + match[3].lower()
        if identifier in seen:
            raise tb.VerifyError("duplicate obfs4 fingerprint")
        seen.add(identifier)
        lines.append(f"bridge {identifier} | {entry}")
    doc = ("\n".join(lines) + "\n").encode("ascii")
    if len(doc) > 65536:
        raise tb.VerifyError("oversized bridge catalog")
    return doc


def build(cfg: Config, st: dict, version: str, artifact_dir: Path | None,
          artifact_id: int | None, notarize_it: bool = True) -> Path:
    """Produce drafts/<tag>/ (assets, manifest, release notes). No network
    writes to GitHub. A failed build leaves only its tool log
    (logs/<tag>-failed.log)."""
    stamp = int(time.time())
    tag = f"tor-{version}-{max(stamp, int(st.get('last_manifest_version') or 0) + 1)}"
    if (cfg.drafts / tag).exists():
        raise tb.VerifyError(f"draft {tag} exists")
    try:
        return _build(cfg, st, version, artifact_dir, artifact_id, notarize_it, stamp)
    except BaseException:
        logs = cfg.work / "logs"
        logs.mkdir(exist_ok=True)
        tool_log = cfg.drafts / tag / "tools.log"
        if tool_log.exists():
            shutil.copyfile(tool_log, logs / f"{tag}-failed.log")
        shutil.rmtree(cfg.drafts / tag, ignore_errors=True)
        shutil.rmtree(cfg.work / "build" / tag, ignore_errors=True)
        raise


def _build(cfg, st, version, artifact_dir, artifact_id, notarize_it, stamp) -> Path:
    mversion = max(stamp, int(st.get("last_manifest_version") or 0) + 1)
    tag = f"tor-{version}-{mversion}"
    draft = cfg.drafts / tag
    work = cfg.work / "build" / tag
    shutil.rmtree(work, ignore_errors=True)
    draft.mkdir(parents=True)
    (draft / "assets").mkdir()
    log_file = draft / "tools.log"
    tb.log(f"building {tag}")

    pending = tb.read_pending(artifact_dir / "pending.txt") if artifact_dir else None
    if pending and pending.upstream_version("tor-expert-bundle") != version:
        raise tb.VerifyError("pending.txt names another bundle version")

    v = tb.fetch_verified(version, list(tb.PLATFORMS), work / "dl")
    catalog = bridge_catalog(v, mversion, work / "transport")
    (draft / "bridges").mkdir()
    (draft / "bridges" / "manifest").write_bytes(catalog)
    files: list[tb.PendingFile] = []
    src: dict[tuple[str, str], Path] = {}
    for plat, wanted in tb.PLATFORMS.items():
        got = tb.extract(v.tarballs[plat], [w.path for w in wanted], work / "src" / plat)
        for w in wanted:
            p = got[w.path]
            src[(plat, w.path)] = p
            files.append(tb.PendingFile(plat, w.path, tb.sha256_file(p), p.stat().st_size,
                                        w.exec, w.sign_id))

    tor_v = tb.embedded_version(src[("macos-aarch64", "tor/tor")], tb.TOR_VERSION_IN_BINARY)
    lyre_v = tb.embedded_version(src[("macos-aarch64", "tor/pluggable_transports/lyrebird")],
                                 tb.LYREBIRD_VERSION_IN_BINARY)
    for plat in tb.PLATFORMS:
        exe = ".exe" if plat.startswith("windows") else ""
        if tb.embedded_version(src[(plat, f"tor/tor{exe}")], tb.TOR_VERSION_IN_BINARY) != tor_v or \
           tb.embedded_version(src[(plat, f"tor/pluggable_transports/lyrebird{exe}")],
                               tb.LYREBIRD_VERSION_IN_BINARY) != lyre_v:
            raise tb.VerifyError(f"{plat}: tor / lyrebird version differs from macos-aarch64")
    upstream = [("tor-expert-bundle", version), ("tor", tor_v), ("lyrebird", lyre_v)]

    if pending:
        # CI's description and bytes must equal what we verified ourselves.
        mine = {(f.platform, f.path): f for f in files}
        theirs = {(f.platform, f.path): f for f in pending.files}
        if mine.keys() != theirs.keys() or len(theirs) != len(pending.files):
            raise tb.VerifyError("artifact file set differs from the verified bundle")
        for k, f in theirs.items():
            m = mine[k]
            if (f.sha256, f.size, f.exec, f.sign_id) != (m.sha256, m.size, m.exec, m.sign_id):
                raise tb.VerifyError(f"artifact entry {k} differs from the verified bundle")
            ap = artifact_dir / k[0] / k[1]
            if tb.sha256_file(ap) != m.sha256:
                raise tb.VerifyError(f"artifact bytes of {k} differ from the verified bundle")
        if pending.bundles.keys() != v.tarballs.keys():
            raise tb.VerifyError("artifact bundle set differs from the verified release")
        for plat, (name, h) in pending.bundles.items():
            if (name, h) != (v.tarballs[plat].name, v.tarball_sha256[plat]):
                raise tb.VerifyError(f"artifact bundle hash for {plat} differs")
        if dict(pending.upstream) != dict(upstream):
            raise tb.VerifyError(f"artifact versions {pending.upstream} != embedded {upstream}")
        tb.log("artifact matches the independently verified bundle")

    # Re-sign the macOS binaries (tor and libevent with the same identity:
    # hardened-runtime library validation needs matching Team IDs).
    signed: dict[tuple[str, str], Path] = {}
    for f in files:
        if f.sign_id:
            out = work / "signed" / f.platform / f.path
            out.parent.mkdir(parents=True, exist_ok=True)
            rcodesign_sign(cfg, src[(f.platform, f.path)], out, f.sign_id, log_file)
            signed[(f.platform, f.path)] = out
            tb.log(f"signed {f.platform}/{f.path} as {f.sign_id}")
    final = []
    for f in files:
        p = signed.get((f.platform, f.path), src[(f.platform, f.path)])
        final.append(tb.PendingFile(f.platform, f.path, tb.sha256_file(p), p.stat().st_size,
                                    f.exec, f.sign_id))
        src[(f.platform, f.path)] = p

    submission = "none (test build; publish refuses it)"
    if notarize_it:
        submission = notarize(cfg, [(f"{k[0]}/{k[1]}", p) for k, p in signed.items()], draft, log_file)
        tb.log(f"notarization Accepted, submission {submission}")

    names = asset_names(final)
    for f in final:
        dst = draft / "assets" / names[(f.platform, f.path)]
        if not dst.exists():
            shutil.copyfile(src[(f.platform, f.path)], dst)
    # Licence texts and the GPL corresponding source of tor.
    lic = io.BytesIO()
    with tarfile.open(fileobj=lic, mode="w:gz") as t:
        for plat in tb.PLATFORMS:
            for name, p in tb.extract(v.tarballs[plat], tb.license_members(v.tarballs[plat]),
                                      work / "lic" / plat).items():
                t.add(p, arcname=f"{plat}/{name}")
    (draft / "assets" / f"licenses-tor-expert-bundle-{version}.tar.gz").write_bytes(lic.getvalue())
    tor_src = tor_source(tor_v, draft / "assets")

    notes = [f"source: {tb.DIST}{version}/ (OpenPGP {tb.TOR_BROWSER_KEY_FPR})",
             f"macOS binaries re-signed: Developer ID, Team {TEAM_ID}, hardened runtime; "
             f"notarization submission {submission}",
             "Windows and Linux binaries: unchanged from the Expert Bundle"]
    manifests = write_manifests(cfg, tag, mversion, upstream, final, names, notes)
    for name, data in manifests.items():
        (draft / name).write_bytes(data)

    meta = {
        "tag": tag, "manifest_version": mversion, "bundle": version, "tor": tor_v,
        "lyrebird": lyre_v, "artifact": artifact_id, "notarization": submission,
        "manifest_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in manifests.items()},
        "bridges_sha256": hashlib.sha256(catalog).hexdigest(),
        "bundle_sha256": v.tarball_sha256, "sums_signer": v.sums_signer, "signers": v.signers,
        "tor_source": {"name": tor_src.name, "sha256": tb.sha256_file(tor_src)},
        "created": stamp, "notarized": notarize_it,
    }
    (draft / "build.json").write_text(json.dumps(meta, indent=2) + "\n")
    (draft / "release-notes.md").write_text(release_notes(cfg, meta))
    shutil.rmtree(work, ignore_errors=True)
    tb.log(f"draft ready: {draft}")
    return draft


def release_notes(cfg: Config, m: dict) -> str:
    rows = "\n".join(f"| `{p}` | `{h}` |" for p, h in m["bundle_sha256"].items())
    return f"""Tor Expert Bundle **{m['bundle']}** (tor {m['tor']}, lyrebird {m['lyrebird']}) for Kirika.

Kirika sidecar version `{m['manifest_version']}` uses `manifest` for macOS and Windows
and `manifest-v2` for all five platforms including Linux. Each has a separate
64-byte Ed25519 `.sig` from the same key, as does `bridges-manifest`.

- Source: `{tb.DIST}{m['bundle']}/`, every bundle verified against the Tor Browser
  Developers signing key `{tb.TOR_BROWSER_KEY_FPR}` (subkey `{m['sums_signer']}`), both its own
  `.asc` and `sha256sums-signed-build.txt`.
- macOS (`macos-aarch64`, `macos-x86_64`): `tor`, `libevent-2.1.7.dylib` and `lyrebird` re-signed
  with Developer ID Application (Team `{TEAM_ID}`), hardened runtime, no entitlements;
  notarized (submission `{m['notarization']}`). Bare Mach-O binaries cannot be stapled; Gatekeeper
  looks the ticket up online when it needs to.
- Windows (`windows-x86_64`): `tor.exe`, `lyrebird.exe` byte-identical to the Expert Bundle.
- Linux (`linux-x86_64`, `linux-aarch64`): `tor`, `libevent-2.1.so.7`, `libcrypto.so.3`,
  `libssl.so.3` and `lyrebird` byte-identical to the Expert Bundle, prefixed by platform.
- `geoip`, `geoip6`: unchanged.

| Bundle | SHA-256 |
|---|---|
{rows}

Licences: `licenses-tor-expert-bundle-{m['bundle']}.tar.gz` (texts from each bundle's `docs/`).
This build of tor is covered by the GNU GPL v3 (see `tor --version`); its corresponding source is
attached as `{m['tor_source']['name']}` (SHA-256 `{m['tor_source']['sha256']}`, from
dist.torproject.org) and is also available from https://gitlab.torproject.org/tpo/core/tor
(tag `tor-{m['tor']}`). How this release was produced: https://github.com/{cfg.repo}
"""


# --------------------------------------------------------------------------
# Manifest signature and publishing


def openssl(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["openssl", *args], capture_output=True,
                          env={"PATH": "/usr/bin:/bin", "LANG": "C"})


ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def manifest_paths(draft: Path) -> list[Path]:
    return [draft / name for name in MANIFEST_PLATFORMS] + [draft / "bridges" / "manifest"]


def verify_manifest_sig(cfg: Config, manifest: Path, pub_hex: str) -> None:
    """Check a detached signature against a raw Ed25519 public key."""
    if not re.fullmatch(r"[0-9a-f]{64}", pub_hex):
        raise tb.VerifyError("public key must be 64 lowercase hex digits")
    sig = manifest.with_suffix(".sig")
    if not sig.is_file() or sig.stat().st_size != 64:
        raise tb.VerifyError(f"{sig.name} must be exactly 64 raw bytes")
    der = ED25519_SPKI_PREFIX + bytes.fromhex(pub_hex)
    pem = b"-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END PUBLIC KEY-----\n"
    with tempfile.TemporaryDirectory(dir=cfg.work) as t:
        (Path(t) / "pub.pem").write_bytes(pem)
        r = openssl(["pkeyutl", "-verify", "-pubin", "-inkey", str(Path(t) / "pub.pem"), "-rawin",
                     "-in", str(manifest), "-sigfile", str(sig)])
    if r.returncode != 0:
        raise tb.VerifyError(f"{manifest.name} signature does not verify against {pub_hex}")


def sign_manifest(cfg: Config, manifest: Path) -> str:
    """64-byte raw Ed25519 signature next to the manifest; returns the
    public key (hex). The private key only ever goes to openssl by path."""
    key = cfg.manifest_key
    if key is None or not key.is_file():
        raise tb.VerifyError("no manifest key")
    with tempfile.TemporaryDirectory(dir=cfg.work) as t:
        pub = Path(t) / "pub.pem"
        if openssl(["pkey", "-in", str(key), "-pubout", "-out", str(pub)]).returncode != 0:
            raise tb.VerifyError("manifest key unreadable")
        text = openssl(["pkey", "-pubin", "-in", str(pub), "-noout", "-text"]).stdout.decode()
        if not text.startswith("ED25519 Public-Key"):
            raise tb.VerifyError("manifest key is not Ed25519")
        pub_hex = "".join(re.findall(r"[0-9a-f]{2}", text.split("pub:", 1)[1]))
        if len(pub_hex) != 64:
            raise tb.VerifyError("cannot read manifest public key")
        if cfg.manifest_pub and pub_hex != cfg.manifest_pub:
            raise tb.VerifyError("manifest key does not match KIRIKA_MANIFEST_PUBKEY")
        sig = manifest.with_suffix(".sig")
        r = openssl(["pkeyutl", "-sign", "-rawin", "-inkey", str(key),
                     "-in", str(manifest), "-out", str(sig)])
        if r.returncode != 0 or sig.stat().st_size != 64:
            sig.unlink(missing_ok=True)
            raise tb.VerifyError("manifest signing failed")
    try:
        verify_manifest_sig(cfg, manifest, pub_hex)
    except tb.VerifyError:
        sig.unlink(missing_ok=True)
        raise
    return pub_hex


def sign_release_manifests(cfg: Config, draft: Path, meta: dict) -> None:
    """Check all three documents before making even a draft release."""
    for name in MANIFEST_PLATFORMS:
        path = draft / name
        if not path.is_file() or tb.sha256_file(path) != meta.get("manifest_sha256", {}).get(name):
            raise tb.VerifyError(f"missing or changed {name}; rebuild this draft")
    catalog = draft / "bridges"
    expected = (f"kirika-tor-bridges-manifest\nversion {meta['manifest_version']}\n"
                f"upstream tor-expert-bundle {meta['bundle']}\nbridge ").encode("ascii")
    if not (catalog / "manifest").is_file() or not (catalog / "manifest").read_bytes().startswith(expected):
        raise tb.VerifyError("missing or mismatched bridge catalog; rebuild this draft")
    if tb.sha256_file(catalog / "manifest") != meta.get("bridges_sha256"):
        raise tb.VerifyError("bridge catalog changed after build")
    pub = cfg.manifest_pub
    for path in manifest_paths(draft):
        if cfg.manifest_pub and path.with_suffix(".sig").exists():
            verify_manifest_sig(cfg, path, cfg.manifest_pub)
        else:
            signed_by = sign_manifest(cfg, path)
            if pub and signed_by != pub:
                raise tb.VerifyError("manifest signing key changed during signing")
            pub = signed_by
    for suffix in ("", ".sig"):
        (draft / "assets" / ("bridges-manifest" + suffix)).write_bytes(
            (catalog / ("manifest" + suffix)).read_bytes())


def publish(cfg: Config, st: dict, draft: Path) -> str:
    meta = json.loads((draft / "build.json").read_text())
    if not meta.get("notarized"):
        raise tb.VerifyError("refusing to publish a draft that was not notarized")
    if set(tb.PLATFORMS) - set(meta["bundle_sha256"]):
        raise tb.VerifyError("draft lacks a platform")
    if meta["manifest_version"] <= int(st.get("last_manifest_version") or 0):
        raise tb.VerifyError("draft manifest version is not above the last published one")
    sign_release_manifests(cfg, draft, meta)
    gh = GitHub(cfg)
    tag = meta["tag"]
    rel = next((r for r in gh.get(f"/repos/{gh.repo}/releases?per_page=100") or []
                if r.get("tag_name") == tag), None)
    if rel is None:
        branch = (gh.get(f"/repos/{gh.repo}") or {}).get("default_branch", "main")
        rel = gh.send("POST", f"/repos/{gh.repo}/releases", {
            "tag_name": tag, "target_commitish": branch, "draft": True,
            "name": f"Tor Expert Bundle {meta['bundle']} (manifest {meta['manifest_version']})",
            "body": (draft / "release-notes.md").read_text(),
        })
    elif not rel.get("draft"):
        raise tb.VerifyError(f"release {tag} already published")
    have = {a["name"]: a for a in rel.get("assets", [])}
    sidecars = [draft / (name + suffix) for name in MANIFEST_PLATFORMS for suffix in ("", ".sig")]
    order = sorted((draft / "assets").iterdir()) + sidecars
    for p in order:
        old = have.get(p.name)
        if old and old.get("state") == "uploaded" and old.get("size") == p.stat().st_size:
            if old.get("digest") == "sha256:" + tb.sha256_file(p):
                continue
        if old:
            gh.delete(f"/repos/{gh.repo}/releases/assets/{old['id']}")
        gh.upload_asset(rel["id"], p.name, p.read_bytes())
        tb.log(f"uploaded {p.name}")
    gh.send("PATCH", f"/repos/{gh.repo}/releases/{rel['id']}", {"draft": False, "make_latest": "true"})
    # Read back anonymously, the way Kirika will.
    url = f"https://github.com/{gh.repo}/releases/download/{tag}/manifest"
    for asset in [*sidecars, draft / "assets" / "bridges-manifest", draft / "assets" / "bridges-manifest.sig"]:
        if tb.http_get(url.rsplit("/", 1)[0] + "/" + asset.name, 64 * 1024) != asset.read_bytes():
            raise tb.VerifyError(f"published {asset.name} differs from the draft")
    st["last_manifest_version"] = meta["manifest_version"]
    st["last_bundle"] = meta["bundle"]
    st.setdefault("published", []).append(tag)
    save_state(cfg, st)
    (draft / "PUBLISHED").write_text(url + "\n")
    tb.log(f"published {tag}: {url}")
    return tag


def unpublished_drafts(cfg: Config) -> list[Path]:
    if not cfg.drafts.is_dir():
        return []
    ds = [d for d in cfg.drafts.iterdir()
          if (d / "build.json").exists() and not (d / "PUBLISHED").exists()]
    return sorted(ds, key=lambda d: json.loads((d / "build.json").read_text())["manifest_version"])


def prune(cfg: Config, keep: int = 3) -> None:
    if not cfg.drafts.is_dir():
        return
    ds = sorted((d for d in cfg.drafts.iterdir() if (d / "build.json").exists()),
                key=lambda d: json.loads((d / "build.json").read_text())["manifest_version"])
    for d in ds[:-keep]:
        shutil.rmtree(d / "assets", ignore_errors=True)  # keep notes / logs / manifest


# --------------------------------------------------------------------------
# Commands


def cmd_run(cfg: Config) -> int:
    st = load_state(cfg)
    gh = GitHub(cfg)
    cands = pending_candidates(gh, st)
    if cands:
        c = cands[0]
        last = st.get("last_bundle")
        if c["id"] in st.get("processed_artifacts", []):
            tb.log(f"artifact {c['id']} ({c['version']}) already processed")
        elif last and tb.version_key(c["version"]) < tb.version_key(last):
            tb.log(f"artifact {c['id']}: bundle {c['version']} is older than published {last}; ignored")
            st.setdefault("processed_artifacts", []).append(c["id"])
            save_state(cfg, st)
        else:
            inbox = fetch_artifact(gh, c, cfg.work / "inbox" / str(c["id"]))
            for d in unpublished_drafts(cfg):  # superseded
                shutil.rmtree(d, ignore_errors=True)
            try:
                build(cfg, st, c["version"], inbox, c["id"])
            except Exception:
                # Do not resubmit to Apple forever: two failed attempts per
                # artifact, then it is skipped until a new artifact appears.
                fails = st.setdefault("failed_artifacts", {})
                fails[str(c["id"])] = fails.get(str(c["id"]), 0) + 1
                if fails[str(c["id"])] >= 2:
                    st.setdefault("processed_artifacts", []).append(c["id"])
                    tb.log(f"artifact {c['id']} failed twice; skipped until a new artifact")
                save_state(cfg, st)
                raise
            finally:
                shutil.rmtree(inbox, ignore_errors=True)
            st.setdefault("processed_artifacts", []).append(c["id"])
            save_state(cfg, st)
    else:
        tb.log("no pending artifact")
    drafts = unpublished_drafts(cfg)
    if drafts:
        d = drafts[-1]
        if cfg.manifest_key is None and not all(p.with_suffix(".sig").is_file() for p in manifest_paths(d)):
            tb.log(f"draft {d.name} is ready but no manifest key is configured "
                   "(KIRIKA_MANIFEST_KEY); not publishing")
        else:
            publish(cfg, st, d)
    prune(cfg)
    return 0


def cmd_build(cfg: Config, a) -> int:
    st = load_state(cfg)
    art = Path(a.artifact_dir) if a.artifact_dir else None
    build(cfg, st, a.version, art, None, notarize_it=not a.no_notarize)
    return 0


def cmd_publish(cfg: Config, a) -> int:
    st = load_state(cfg)
    drafts = [cfg.drafts / a.tag] if a.tag else unpublished_drafts(cfg)[-1:]
    if not drafts:
        tb.log("no draft")
        return 0
    signatures = [a.signature, a.signature_v2, a.bridges_signature]
    if any(signatures):
        if not all(signatures):
            raise tb.VerifyError("provide --signature, --signature-v2 and --bridges-signature together")
        if not cfg.manifest_pub:
            raise tb.VerifyError("--signature needs KIRIKA_MANIFEST_PUBKEY")
        verified = {}
        for path, source in zip(manifest_paths(drafts[0]), signatures, strict=True):
            data = Path(source).read_bytes()
            if len(data) != 64:
                raise tb.VerifyError("signature file must be exactly 64 raw bytes")
            with tempfile.TemporaryDirectory(dir=cfg.work) as td:
                staged = Path(td) / path.name
                staged.write_bytes(path.read_bytes())
                staged.with_suffix(".sig").write_bytes(data)
                verify_manifest_sig(cfg, staged, cfg.manifest_pub)
            verified[path.with_suffix(".sig")] = data
        for path, data in verified.items():
            path.write_bytes(data)
    if a.sign_only:
        sign_release_manifests(cfg, drafts[0], json.loads((drafts[0] / "build.json").read_text()))
        tb.log("all three manifest signatures verified")
        return 0
    publish(cfg, st, drafts[0])
    return 0


def cmd_status(cfg: Config) -> int:
    print(json.dumps(load_state(cfg), indent=2))
    for d in unpublished_drafts(cfg):
        m = json.loads((d / "build.json").read_text())
        signed = all(p.with_suffix(".sig").is_file() for p in manifest_paths(d))
        print(f"draft {d.name}: bundle {m['bundle']}, notarization {m['notarization']}, "
              f"signed={'yes' if signed else 'no'}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo")
    ap.add_argument("--workdir")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run")
    b = sub.add_parser("build")
    b.add_argument("--version", required=True)
    b.add_argument("--artifact-dir", help="unpacked tor-pending artifact to cross-check")
    b.add_argument("--no-notarize", action="store_true")
    p = sub.add_parser("publish")
    p.add_argument("--tag")
    p.add_argument("--manifest-key")
    p.add_argument("--sign-only", action="store_true")
    p.add_argument("--bridges-signature", help="raw Ed25519 signature for bridges/manifest")
    p.add_argument("--signature", help="raw Ed25519 signature for manifest")
    p.add_argument("--signature-v2", help="raw Ed25519 signature for manifest-v2")
    sub.add_parser("status")
    a = ap.parse_args()
    cfg = Config(a)
    cfg.work.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    lock = open(cfg.work / ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        tb.log("another signer run holds the lock")
        return 0
    try:
        if a.cmd == "run":
            return cmd_run(cfg)
        if a.cmd == "build":
            return cmd_build(cfg, a)
        if a.cmd == "publish":
            return cmd_publish(cfg, a)
        return cmd_status(cfg)
    except AuthError as e:
        tb.log(f"GitHub rejected the token: {e}")
        return 3
    except (tb.VerifyError, urllib.error.URLError, subprocess.TimeoutExpired) as e:
        tb.log(f"FAILED: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
