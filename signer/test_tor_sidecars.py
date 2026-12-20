# Copyright (c) 2026 ShirabeNetwork. All rights reserved. See LICENSE.
"""Offline tests for the CI artifact and the two Tor manifest audiences."""

import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import extract
import signer
import tor_bundle as tb


VERSION = "16.0.4"
LEGACY = ("macos-aarch64", "macos-x86_64", "windows-x86_64")
LINUX = ("linux-x86_64", "linux-aarch64")
DATA = ("data/geoip", "data/geoip6")
MAC_BIN = ("tor/tor", "tor/libevent-2.1.7.dylib", "tor/pluggable_transports/lyrebird")
WIN_BIN = ("tor/tor.exe", "tor/pluggable_transports/lyrebird.exe")
LINUX_BIN = ("tor/tor", "tor/libevent-2.1.so.7", "tor/libcrypto.so.3", "tor/libssl.so.3",
             "tor/pluggable_transports/lyrebird")
EXPECTED = dict(zip(LEGACY + LINUX, (MAC_BIN, MAC_BIN, WIN_BIN, LINUX_BIN, LINUX_BIN)))


class PlatformTest(unittest.TestCase):
    def test_exact_files_modes_and_apple_identifiers(self):
        self.assertEqual(tuple(tb.PLATFORMS), LEGACY + LINUX)
        for plat, binaries in EXPECTED.items():
            with self.subTest(platform=plat):
                ids = {}
                if plat.startswith("macos-"):
                    ids = dict(zip(MAC_BIN, ("network.shirabe.kirika.sidecar." + n
                                             for n in ("tor", "libevent", "lyrebird"))))
                self.assertEqual(tb.PLATFORMS[plat], tuple(
                    tb.Wanted(path, path in binaries, ids.get(path)) for path in binaries + DATA))

    def test_latest_requires_all_five_signed_bundles_once(self):
        self.assertEqual(tb.PROBE_PLATFORM, "linux-x86_64")
        names = tb.required_names(VERSION)
        expected = [tb.SUMS, tb.SUMS + ".asc"]
        for plat in EXPECTED:
            name = f"tor-expert-bundle-{plat}-{VERSION}.tar.gz"
            expected.extend([name, name + ".asc"])
        self.assertCountEqual(names, expected)
        newer = tb.required_names("16.0.5")
        newer.remove("tor-expert-bundle-linux-aarch64-16.0.5.tar.gz.asc")
        with patch.object(tb, "_listing", side_effect=[["16.0.5/", VERSION + "/"], newer, names]):
            self.assertEqual(tb.latest_complete(), VERSION)

    def test_only_identical_geoip_may_share_an_asset(self):
        files = [tb.PendingFile(plat, path, "a" * 64, 10, path not in DATA, None)
                 for plat, binaries in EXPECTED.items() for path in binaries + DATA]
        names = signer.asset_names(files)
        self.assertEqual(len(names), 28)
        self.assertEqual(len(set(names.values())), 20)
        for f in files:
            prefix = "" if f.path in DATA + WIN_BIN else f.platform + "-"
            self.assertEqual(names[f.platform, f.path], prefix + Path(f.path).name)
        files[-1].sha256 = "b" * 64
        with self.assertRaisesRegex(tb.VerifyError, "collision"):
            signer.asset_names(files)


class PipelineTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.cfg = SimpleNamespace(work=root, drafts=root / "drafts", repo="example/sidecars",
                                   expires_days=3)
        self.out = root / "out"
        self.verified = tb.Verified(VERSION, root, "fixture")
        for plat, binaries in EXPECTED.items():
            bundle = root / tb.tarball(plat, VERSION)
            members = {p: f"{plat}/{p}".encode() for p in binaries}
            members[binaries[0]] += b" (on Tor 0.4.9.18 abcdef12)"
            members[binaries[-1]] += b" main.lyrebirdVersion=0.10.0 "
            members.update({name: name.encode() for name in DATA})
            members["docs/tor.txt"] = plat.encode()
            if plat == "linux-aarch64":
                members["docs/zlib.txt"] = b"optional license"
            with tarfile.open(bundle, "w:gz") as archive:
                for name, data in members.items():
                    info = tarfile.TarInfo(name)
                    info.size = len(data)
                    archive.addfile(info, io.BytesIO(data))
            self.verified.tarballs[plat] = bundle
            self.verified.tarball_sha256[plat] = tb.sha256_file(bundle)

        self.enterContext(patch.object(tb, "log"))
        self.fetch = self.enterContext(patch.object(tb, "fetch_verified", return_value=self.verified))
        self.enterContext(patch.object(signer, "bridge_catalog", return_value=b"fixture"))
        self.apple = self.enterContext(patch.object(signer, "rcodesign_sign", side_effect=self.resign))
        self.enterContext(patch.object(signer, "tor_source", side_effect=self.source))
        argv = ["extract.py", "--out", str(self.out), "--work", str(root), "--version", VERSION]
        with patch.object(sys, "argv", argv), patch.dict(os.environ, GITHUB_OUTPUT=""), \
                patch.object(extract, "probe_versions", return_value=("0.4.9.18", "0.10.0")) as probe:
            self.assertEqual(extract.main(), 0)
            probe.assert_called_once_with(self.verified.tarballs["linux-x86_64"], root / "probe")
            self.fetch.assert_called_once_with(VERSION, list(EXPECTED), root / "dl")

    @staticmethod
    def resign(cfg, src, dst, ident, log):
        dst.write_bytes(src.read_bytes() + b" macOS signature")

    @staticmethod
    def source(version, dest):
        path = dest / f"tor-{version}.tar.gz"
        path.write_bytes(b"fixture")
        return path

    def build(self):
        return signer.build(self.cfg, {"last_manifest_version": 2_000_000_000}, VERSION,
                            self.out, 1, notarize_it=False)

    def test_artifact_assets_and_licenses(self):
        pending = tb.read_pending(self.out / "pending.txt")
        self.assertEqual(list(pending.bundles), list(EXPECTED))
        self.assertEqual([(f.platform, f.path) for f in pending.files],
                         [(p, name) for p, bins in EXPECTED.items() for name in bins + DATA])
        draft = self.build()
        self.assertEqual(self.fetch.call_args.args[1], list(EXPECTED))
        self.assertEqual(self.apple.call_count, 6)
        assets = draft / "assets"
        license_name = f"licenses-tor-expert-bundle-{VERSION}.tar.gz"
        expected = {license_name, "tor-0.4.9.18.tar.gz"}
        for f in pending.files:
            original = (self.out / f.platform / f.path).read_bytes()
            prefix = "" if f.path in WIN_BIN + DATA else f.platform + "-"
            name = prefix + Path(f.path).name
            expected.add(name)
            if f.platform.startswith("macos-") and f.path in MAC_BIN:
                original += b" macOS signature"
            self.assertEqual((assets / name).read_bytes(), original)
        self.assertEqual({p.name for p in assets.iterdir()}, expected)
        with tarfile.open(assets / license_name) as licenses:
            self.assertCountEqual(licenses.getnames(), [p + "/docs/tor.txt" for p in EXPECTED]
                                  + ["linux-aarch64/docs/zlib.txt"])
            for entry in licenses:
                plat, _, name = entry.name.split("/")
                ci = self.out / "licenses" / plat / name
                self.assertEqual(licenses.extractfile(entry).read(), ci.read_bytes())

    def test_manifest_legacy_subset_and_full_payload(self):
        with patch.object(signer.time, "time", return_value=1_900_000_000):
            draft = self.build()
        legacy = (draft / "manifest").read_text()
        full = (draft / "manifest-v2").read_text()
        self.assertTrue(full.startswith(legacy + "platform linux-x86_64\n"))
        base = f"https://github.com/example/sidecars/releases/download/{draft.name}/"
        for text, platforms in ((legacy, LEGACY), (full, LEGACY + LINUX)):
            expected = ["kirika-sidecar-manifest", "version 2000000001", "expires 1900259200",
                        "sidecar tor", f"upstream tor-expert-bundle {VERSION} tor 0.4.9.18 lyrebird 0.10.0"]
            for plat in platforms:
                expected.append(f"platform {plat}")
                for path in EXPECTED[plat] + DATA:
                    name = ("" if path in WIN_BIN + DATA else plat + "-") + Path(path).name
                    p = draft / "assets" / name
                    flag = "" if path in DATA else " exec"
                    expected.append(f"file {path} {tb.sha256_file(p)} {p.stat().st_size} {base}{name}{flag}")
            self.assertEqual([line for line in text.splitlines() if not line.startswith("#")], expected)
        meta = json.loads((draft / "build.json").read_text())
        self.assertEqual(meta["manifest_sha256"],
                         {n: tb.sha256_file(draft / n) for n in ("manifest", "manifest-v2")})

    def test_reject_modified_linux_bytes_before_signing(self):
        (self.out / "linux-aarch64/tor/libssl.so.3").write_bytes(b"modified")
        with self.assertRaisesRegex(tb.VerifyError, "artifact bytes"):
            self.build()
        self.apple.assert_not_called()

    def test_reject_missing_linux_bundle_record(self):
        pending = tb.read_pending(self.out / "pending.txt")
        del pending.bundles["linux-x86_64"]
        tb.write_pending(pending, self.out / "pending.txt")
        with self.assertRaisesRegex(tb.VerifyError, "bundle set"):
            self.build()
        self.apple.assert_not_called()


if __name__ == "__main__":
    unittest.main()
