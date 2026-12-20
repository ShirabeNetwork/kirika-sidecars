# Copyright (c) 2026 ShirabeNetwork. All rights reserved. See LICENSE.
"""Tor Expert Bundle: find a release, download it, verify Tor's OpenPGP
signatures and pull out the files Kirika ships.

Shared by the CI extractor (`extract.py`) and the netcup signer
(`signer.py`). Python 3.11 standard library plus the `gpg` binary.
Nothing here reads or handles any Kirika secret.
"""

from __future__ import annotations

import hashlib
import html.parser
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

DIST = "https://dist.torproject.org/torbrowser/"
USER_AGENT = "kirika-sidecars (+https://github.com/ShirabeNetwork/kirika-sidecars)"

# "Tor Browser Developers (signing key) <torbrowser@torproject.org>".
# Primary key fingerprint as published by the Tor Project at
# https://support.torproject.org/tbb/how-to-verify-signature/ and served by
# its WKD (openpgpkey.torproject.org). The signing *subkey* rotates; only the
# primary key is pinned. See docs/pipeline.md ("Tor signing key").
TOR_BROWSER_KEY_FPR = "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"
TOR_BROWSER_KEY_UID = "torbrowser@torproject.org"
KEYS_OPENPGP_ORG = "https://keys.openpgp.org/vks/v1/by-fingerprint/" + TOR_BROWSER_KEY_FPR

SUMS = "sha256sums-signed-build.txt"
VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){1,3}$")  # stable releases only
MAX_BUNDLE = 200 * 1024 * 1024
MAX_SMALL = 1024 * 1024

# Identifiers used for the Developer ID signatures (reverse DNS of the
# Kirika project; identical identifier on every platform/version so that
# the designated requirement stays stable).
SIGN_ID_PREFIX = "network.shirabe.kirika.sidecar."


@dataclass(frozen=True)
class Wanted:
    """One file Kirika ships from a bundle."""

    path: str  # path inside the archive == path in the Kirika manifest
    exec: bool
    sign_id: str | None = None  # macOS: Developer ID re-sign with this identifier


LINUX_FILES = (
    Wanted("tor/tor", True),
    Wanted("tor/libevent-2.1.so.7", True),
    Wanted("tor/libcrypto.so.3", True),
    Wanted("tor/libssl.so.3", True),
    Wanted("tor/pluggable_transports/lyrebird", True),
    Wanted("data/geoip", False),
    Wanted("data/geoip6", False),
)

PLATFORMS: dict[str, tuple[Wanted, ...]] = {
    "macos-aarch64": (
        Wanted("tor/tor", True, SIGN_ID_PREFIX + "tor"),
        Wanted("tor/libevent-2.1.7.dylib", True, SIGN_ID_PREFIX + "libevent"),
        Wanted("tor/pluggable_transports/lyrebird", True, SIGN_ID_PREFIX + "lyrebird"),
        Wanted("data/geoip", False),
        Wanted("data/geoip6", False),
    ),
    "macos-x86_64": (
        Wanted("tor/tor", True, SIGN_ID_PREFIX + "tor"),
        Wanted("tor/libevent-2.1.7.dylib", True, SIGN_ID_PREFIX + "libevent"),
        Wanted("tor/pluggable_transports/lyrebird", True, SIGN_ID_PREFIX + "lyrebird"),
        Wanted("data/geoip", False),
        Wanted("data/geoip6", False),
    ),
    "windows-x86_64": (
        Wanted("tor/tor.exe", True),
        Wanted("tor/pluggable_transports/lyrebird.exe", True),
        Wanted("data/geoip", False),
        Wanted("data/geoip6", False),
    ),
    "linux-x86_64": LINUX_FILES,
    "linux-aarch64": LINUX_FILES,
}

# Licence texts shipped next to the binaries (docs/ of the bundle).
LICENSE_DOCS = ("tor.txt", "libevent.txt", "openssl.txt", "lyrebird.txt", "zlib.txt")

# CI reuses this verified release bundle for version probes. The signer
# never executes downloaded code.
PROBE_PLATFORM = "linux-x86_64"


class VerifyError(Exception):
    """A download, signature or content check failed."""


def tarball(platform: str, version: str) -> str:
    return f"tor-expert-bundle-{platform}-{version}.tar.gz"


def log(msg: str) -> None:
    print(msg, flush=True)


# --------------------------------------------------------------------------
# HTTP


def http_get(url: str, max_bytes: int, timeout: int = 120) -> bytes:
    if not url.startswith("https://"):
        raise VerifyError(f"refusing non-https URL {url}")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        if not r.geturl().startswith("https://"):
            raise VerifyError(f"redirected off https: {url}")
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise VerifyError(f"{url}: larger than {max_bytes} bytes")
    return data


def download(url: str, dest: Path, max_bytes: int) -> Path:
    data = http_get(url, max_bytes, timeout=600)
    tmp = dest.with_name(dest.name + ".part")
    tmp.write_bytes(data)
    tmp.replace(dest)
    return dest


class _Hrefs(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.hrefs: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.hrefs.append(v)


def _listing(url: str) -> list[str]:
    p = _Hrefs()
    p.feed(http_get(url, MAX_SMALL).decode("utf-8", "replace"))
    return p.hrefs


def version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def required_names(version: str) -> list[str]:
    names = [SUMS, SUMS + ".asc"]
    for p in PLATFORMS:
        names += [tarball(p, version), tarball(p, version) + ".asc"]
    return names


def complete(version: str) -> bool:
    """Whether dist has every file we need for `version`."""
    have = set(_listing(f"{DIST}{version}/"))
    return all(n in have for n in required_names(version))


def latest_complete() -> str:
    """Newest stable release that has all needed bundles (some releases are
    Android/Linux-only)."""
    versions = []
    for h in _listing(DIST):
        v = h.rstrip("/")
        if h.endswith("/") and VERSION_RE.match(v):
            versions.append(v)
    for v in sorted(set(versions), key=version_key, reverse=True)[:8]:
        if complete(v):
            return v
    raise VerifyError("no recent Tor Browser release has all needed Expert Bundles")


# --------------------------------------------------------------------------
# OpenPGP


class Keyring:
    """A throw-away GnuPG home holding only the pinned Tor Browser key."""

    def __init__(self, parent: Path):
        parent.mkdir(parents=True, exist_ok=True)
        self.home = Path(tempfile.mkdtemp(prefix="gnupg-", dir=parent))
        os.chmod(self.home, 0o700)
        self.env = {
            "GNUPGHOME": str(self.home),
            "PATH": "/usr/bin:/bin",
            "LANG": "C",
            "HOME": str(self.home),
        }
        self._load()

    def _gpg(self, *args: str, input: bytes | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["gpg", "--batch", "--no-tty", "--no-auto-key-retrieve", *args],
            env=self.env,
            input=input,
            capture_output=True,
        )

    def _load(self) -> None:
        # 1) The Tor Project's WKD (what its own docs use), 2) keys.openpgp.org.
        r = self._gpg("--auto-key-locate", "clear,nodefault,wkd", "--locate-keys", TOR_BROWSER_KEY_UID)
        if r.returncode != 0 or not self._pinned_present():
            log("WKD lookup failed; trying keys.openpgp.org")
            key = http_get(KEYS_OPENPGP_ORG, MAX_SMALL)
            r = self._gpg("--import", input=key)
            if r.returncode != 0:
                raise VerifyError("could not import the Tor Browser signing key")
        primaries = self._primaries()
        if primaries != [TOR_BROWSER_KEY_FPR]:
            raise VerifyError(f"keyring holds {primaries}, expected only {TOR_BROWSER_KEY_FPR}")

    def _primaries(self) -> list[str]:
        out = self._gpg("--with-colons", "--fingerprint", "--list-keys").stdout.decode()
        fprs, want_fpr = [], False
        for line in out.splitlines():
            f = line.split(":")
            if f[0] == "pub":
                want_fpr = True
            elif f[0] == "fpr" and want_fpr:
                fprs.append(f[9])
                want_fpr = False
            elif f[0] == "sub":
                want_fpr = False
        return fprs

    def _pinned_present(self) -> bool:
        return TOR_BROWSER_KEY_FPR in self._primaries()

    def verify(self, sig: Path, data: Path) -> str:
        """Detached signature check; returns the signing (sub)key fingerprint.
        Requires a good, valid signature whose primary key is the pinned one."""
        r = self._gpg("--status-fd", "1", "--verify", str(sig), str(data))
        status = r.stdout.decode("utf-8", "replace").splitlines()
        bad = [s for s in status if s.split()[1:2] and s.split()[1] in
               ("BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NO_PUBKEY")]
        valid = [s.split() for s in status if s.startswith("[GNUPG:] VALIDSIG ")]
        good = [s for s in status if s.startswith("[GNUPG:] GOODSIG ")]
        if r.returncode != 0 or bad or len(valid) != 1 or len(good) != 1:
            raise VerifyError(f"OpenPGP verification failed for {data.name}: {bad or r.returncode}")
        v = valid[0]
        # VALIDSIG <fpr> <date> <ts> <expire> <ver> <rsvd> <pk-algo> <hash-algo> <class> <primary-fpr>
        if v[-1] != TOR_BROWSER_KEY_FPR:
            raise VerifyError(f"{data.name}: signed by {v[-1]}, not the pinned Tor Browser key")
        return v[2]

    def close(self) -> None:
        subprocess.run(["gpgconf", "--kill", "all"], env=self.env, capture_output=True)
        shutil.rmtree(self.home, ignore_errors=True)


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class Verified:
    version: str
    dir: Path
    sums_signer: str
    tarballs: dict[str, Path] = field(default_factory=dict)  # platform -> path
    tarball_sha256: dict[str, str] = field(default_factory=dict)
    signers: dict[str, str] = field(default_factory=dict)


def fetch_verified(version: str, platforms: list[str], dest: Path) -> Verified:
    """Download `sha256sums-signed-build.txt` and the bundles for `platforms`
    from dist.torproject.org and verify everything with the pinned key:
    each bundle's own `.asc` *and* its line in the signed sums file."""
    if not VERSION_RE.match(version):
        raise VerifyError(f"bad version {version!r}")
    dest.mkdir(parents=True, exist_ok=True)
    base = f"{DIST}{version}/"
    ring = Keyring(dest)
    try:
        download(base + SUMS, dest / SUMS, MAX_SMALL)
        download(base + SUMS + ".asc", dest / (SUMS + ".asc"), MAX_SMALL)
        out = Verified(version, dest, ring.verify(dest / (SUMS + ".asc"), dest / SUMS))
        sums = {}
        for line in (dest / SUMS).read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                sums[parts[1].lstrip("*")] = parts[0]
        for p in platforms:
            name = tarball(p, version)
            if name not in sums:
                raise VerifyError(f"{name} not listed in {SUMS}")
            download(base + name, dest / name, MAX_BUNDLE)
            download(base + name + ".asc", dest / (name + ".asc"), MAX_SMALL)
            out.signers[p] = ring.verify(dest / (name + ".asc"), dest / name)
            got = sha256_file(dest / name)
            if got != sums[name]:
                raise VerifyError(f"{name}: sha256 {got} != signed sums {sums[name]}")
            out.tarballs[p] = dest / name
            out.tarball_sha256[p] = got
            log(f"verified {name} sha256={got} signer={out.signers[p]}")
        return out
    finally:
        ring.close()


# --------------------------------------------------------------------------
# Extraction


def _safe_rel(path: str) -> bool:
    parts = path.split("/")
    return bool(path) and not path.startswith("/") and all(
        p not in ("", ".", "..") and re.fullmatch(r"[A-Za-z0-9._-]+", p) for p in parts
    )


def extract(bundle: Path, members: list[str], out: Path) -> dict[str, Path]:
    """Copy regular-file `members` out of `bundle` into `out/<member>`.
    Never uses extractall; refuses links, devices and odd paths."""
    got: dict[str, Path] = {}
    with tarfile.open(bundle, "r:gz") as tf:
        for m in tf.getmembers():
            name = m.name[2:] if m.name.startswith("./") else m.name
            if name not in members:
                continue
            if not m.isreg() or not _safe_rel(name):
                raise VerifyError(f"{bundle.name}: {name} is not a plain file")
            if name in got:
                raise VerifyError(f"{bundle.name}: {name} appears twice")
            dst = out / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            src = tf.extractfile(m)
            assert src is not None
            with open(dst, "wb") as f:
                shutil.copyfileobj(src, f)
            os.chmod(dst, 0o700 if m.mode & 0o111 else 0o600)
            got[name] = dst
    missing = [n for n in members if n not in got]
    if missing:
        raise VerifyError(f"{bundle.name}: missing {missing}")
    return got


TOR_VERSION_IN_BINARY = re.compile(rb"\(on Tor ([0-9]+(?:\.[0-9]+){3}) [0-9a-f]{8,40}\)")
LYREBIRD_VERSION_IN_BINARY = re.compile(rb"main\.lyrebirdVersion=([0-9][0-9A-Za-z.-]{0,30})[\" ]")


def embedded_version(binary: Path, pattern: re.Pattern) -> str:
    """The version string a build embeds (read, never executed)."""
    found = {m.group(1).decode() for m in pattern.finditer(binary.read_bytes())}
    if len(found) != 1:
        raise VerifyError(f"{binary.name}: embedded version ambiguous or missing: {sorted(found)}")
    return found.pop()


def license_members(bundle: Path) -> list[str]:
    with tarfile.open(bundle, "r:gz") as tf:
        names = {m.name.removeprefix("./") for m in tf.getmembers() if m.isreg()}
    return [f"docs/{d}" for d in LICENSE_DOCS if f"docs/{d}" in names]


# --------------------------------------------------------------------------
# The "pending" description CI hands to the signer.
#
#   kirika-sidecar-pending 1
#   sidecar tor
#   upstream tor-expert-bundle <v> tor <v> lyrebird <v>
#   bundle <platform> <tarball name> <tarball sha256>
#   file <platform> <path> <sha256> <size> <exec|-> <sign-id|->
#
# Files sit next to it in the artifact as <platform>/<path>; licence texts
# as licenses/<platform>/<name>.

PENDING_MAGIC = "kirika-sidecar-pending 1"


@dataclass
class PendingFile:
    platform: str
    path: str
    sha256: str
    size: int
    exec: bool
    sign_id: str | None


@dataclass
class Pending:
    upstream: list[tuple[str, str]]
    bundles: dict[str, tuple[str, str]]  # platform -> (tarball, sha256)
    files: list[PendingFile]

    def upstream_version(self, name: str) -> str:
        for n, v in self.upstream:
            if n == name:
                return v
        raise VerifyError(f"pending: no upstream {name}")


def write_pending(p: Pending, path: Path) -> None:
    lines = [PENDING_MAGIC, "sidecar tor",
             "upstream " + " ".join(f"{n} {v}" for n, v in p.upstream)]
    for plat, (name, h) in p.bundles.items():
        lines.append(f"bundle {plat} {name} {h}")
    for f in p.files:
        lines.append(f"file {f.platform} {f.path} {f.sha256} {f.size} "
                     f"{'exec' if f.exec else '-'} {f.sign_id or '-'}")
    path.write_text("\n".join(lines) + "\n")


TOKEN_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")


def read_pending(path: Path) -> Pending:
    text = path.read_text()
    lines = text.splitlines()
    if not lines or lines[0] != PENDING_MAGIC or len(text) > 64 * 1024:
        raise VerifyError("pending: bad header")
    up, bundles, files = [], {}, []
    for line in lines[1:]:
        f = line.split()
        if not f or f[0] == "sidecar" and f[1:] == ["tor"]:
            continue
        if not all(TOKEN_RE.fullmatch(x) or _safe_rel(x) for x in f):
            raise VerifyError(f"pending: bad token in {line!r}")
        if f[0] == "upstream" and len(f) % 2 == 1:
            up = list(zip(f[1::2], f[2::2]))
        elif f[0] == "bundle" and len(f) == 4 and f[1] in PLATFORMS:
            bundles[f[1]] = (f[2], f[3])
        elif f[0] == "file" and len(f) == 7 and f[1] in PLATFORMS and _safe_rel(f[2]):
            if not re.fullmatch(r"[0-9a-f]{64}", f[3]) or not f[4].isdigit():
                raise VerifyError(f"pending: bad file line {line!r}")
            files.append(PendingFile(f[1], f[2], f[3], int(f[4]), f[5] == "exec",
                                     None if f[6] == "-" else f[6]))
        else:
            raise VerifyError(f"pending: unexpected line {line!r}")
    return Pending(up, bundles, files)
