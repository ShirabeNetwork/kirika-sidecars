"""Offline regression checks. No credentials, real GitHub calls or production keys."""
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import signer
import tor_bundle as tb

LINE = "obfs4 1.1.1.1:443 " + "A" * 40 + " cert=" + "Z" * 70 + " iat-mode=0"


class CatalogTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bundle = self.root / "example.tar.gz"
        plat = "macos-aarch64"
        self.v = tb.Verified("16.0.4", self.root, "fixture", {plat: self.bundle})
        self.write_defaults([LINE])

    def write_defaults(self, lines):
        data = json.dumps({"bridges": {"obfs4": lines, "other": ["unused"]}}).encode()
        with tarfile.open(self.bundle, "w:gz") as archive:
            member = tarfile.TarInfo("tor/pluggable_transports/pt_config.json")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        self.v.tarball_sha256["macos-aarch64"] = tb.sha256_file(self.bundle)

    def build(self):
        return signer.bridge_catalog(self.v, 42, self.root / "out")

    def test_only_public_defaults(self):
        self.assertEqual(self.build().decode(), "kirika-tor-bridges-manifest\nversion 42\n"
                         "upstream tor-expert-bundle 16.0.4\nbridge obfs4-" + "a" * 40 + " | " + LINE + "\n")

    def test_reject_bad_defaults_or_unverified_archive(self):
        for lines in ([], [LINE, LINE], [LINE + "\nversion 2"], [LINE.replace("1.1.1.1", "127.0.0.1")],
                      [LINE.replace(":443", ":0")], ["bad"], None):
            self.write_defaults(lines)
            with self.assertRaises(tb.VerifyError):
                self.build()
        self.write_defaults([LINE])
        self.bundle.write_bytes(b"modified")
        with self.assertRaises(tb.VerifyError):
            self.build()

    def test_publish_signed_pair_and_reject_damage(self):
        path = self.root
        # Exercise the same OpenSSL for generation and verification. On macOS
        # /usr/bin/openssl is LibreSSL, unlike the signing host's OpenSSL 3.
        openssl = shutil.which("openssl")
        self.assertIsNotNone(openssl)

        def run_openssl(args):
            return subprocess.run([openssl, *args], capture_output=True, env={"LANG": "C"})

        if sys.platform == "darwin":
            runner = patch.object(signer, "openssl", run_openssl)
            runner.start()
            self.addCleanup(runner.stop)
        key = path / "test.key"
        subprocess.run([openssl, "genpkey", "-algorithm", "Ed25519", "-out", str(key)], check=True)
        pub = subprocess.check_output([openssl, "pkey", "-in", str(key), "-pubout", "-outform", "DER"])
        cfg = SimpleNamespace(work=path, manifest_key=key, manifest_pub=pub[-32:].hex())
        (path / "assets").mkdir()
        (path / "bridges").mkdir()
        (path / "manifest").write_bytes(b"example binary manifest")
        catalog = path / "bridges" / "manifest"
        catalog.write_bytes(self.build())
        meta = dict(manifest_version=42, bundle=self.v.version, tag="test", notarized=True,
                    bundle_sha256=dict.fromkeys(tb.PLATFORMS, "fixture"), bridges_sha256=tb.sha256_file(catalog))
        (path / "build.json").write_text(json.dumps(meta))
        with patch.object(signer, "GitHub") as github, patch.object(tb, "http_get") as fetch, \
                patch.object(signer, "save_state"):
            gh = github.return_value
            gh.repo = "fixture"
            gh.get.return_value = [dict(tag_name="test", id=3, draft=True, assets=[
                dict(name="bridges-manifest.sig", id=5, state="uploaded", size=64, digest="stale")])]
            uploaded = {}
            gh.upload_asset.side_effect = lambda _, name, data: uploaded.update({name: data})
            fetch.side_effect = lambda url, _: uploaded[url.rsplit("/", 1)[-1]]
            signer.publish(cfg, {}, path)
            self.assertEqual(set(uploaded), {"manifest", "manifest.sig", "bridges-manifest", "bridges-manifest.sig"})
            self.assertEqual(fetch.call_count, 4)
            self.assertEqual(uploaded["bridges-manifest"], self.build())
            github.reset_mock()
            cfg.manifest_key = None
            signer.sign_release_manifests(cfg, path, meta)
            (path / "bridges" / "manifest.sig").write_bytes(uploaded["manifest.sig"])
            for state in ("wrong signature", "modified", "missing"):
                if state == "modified":
                    catalog.write_bytes(self.build() + b"\n")
                if state == "missing":
                    catalog.unlink()
                with self.assertRaises(tb.VerifyError):
                    signer.publish(cfg, {}, path)
                github.assert_not_called()


if __name__ == "__main__":
    unittest.main()
