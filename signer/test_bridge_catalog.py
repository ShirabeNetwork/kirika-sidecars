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

    def prepare_draft(self):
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
        cfg = SimpleNamespace(work=path, drafts=path.parent, state_file=path / "state.json",
                              manifest_key=key, manifest_pub=pub[-32:].hex())
        (path / "assets").mkdir()
        (path / "bridges").mkdir()
        (path / "manifest").write_bytes(b"example binary manifest")
        (path / "manifest-v2").write_bytes(b"example binary manifest with Linux")
        catalog = path / "bridges" / "manifest"
        catalog.write_bytes(self.build())
        meta = dict(manifest_version=42, bundle=self.v.version, tag="test", notarized=True,
                    manifest_sha256={n: tb.sha256_file(path / n) for n in ("manifest", "manifest-v2")},
                    bundle_sha256=dict.fromkeys(tb.PLATFORMS, "fixture"), bridges_sha256=tb.sha256_file(catalog))
        (path / "build.json").write_text(json.dumps(meta))
        return cfg, meta

    def test_publish_signed_manifests_and_read_back_all_six_files(self):
        path = self.root
        cfg, _ = self.prepare_draft()
        with patch.object(signer, "GitHub") as github, patch.object(tb, "http_get") as fetch, \
                patch.object(signer, "save_state") as save:
            gh = github.return_value
            gh.repo = "fixture"
            gh.get.return_value = [dict(tag_name="test", id=3, draft=True, assets=[
                dict(name="bridges-manifest.sig", id=5, state="uploaded", size=64, digest="stale")])]
            uploaded = {}
            gh.upload_asset.side_effect = lambda _, name, data: uploaded.update({name: data})
            fetch.side_effect = lambda url, _: uploaded[url.rsplit("/", 1)[-1]]
            signer.publish(cfg, {}, path)
            names = ("manifest", "manifest-v2", "bridges-manifest")
            self.assertEqual(set(uploaded), {n + suffix for n in names for suffix in ("", ".sig")})
            self.assertEqual({call.args[0].split("/")[-1] for call in fetch.call_args_list}, set(uploaded))
            self.assertEqual(fetch.call_count, 6)
            self.assertEqual(uploaded["bridges-manifest"], self.build())
            for name, doc in zip(names, signer.manifest_paths(path), strict=True):
                self.assertEqual(len(uploaded[name + ".sig"]), 64)
                self.assertEqual(uploaded[name], doc.read_bytes())
                self.assertEqual(uploaded[name + ".sig"], doc.with_suffix(".sig").read_bytes())
            save.assert_called_once()

            # A bad anonymous readback must never advance local release state.
            save.reset_mock()
            (path / "PUBLISHED").unlink()
            fetch.side_effect = lambda url, _: (b"damaged" if url.endswith("/manifest-v2")
                                                else uploaded[url.rsplit("/", 1)[-1]])
            with self.assertRaisesRegex(tb.VerifyError, "published manifest-v2 differs"):
                signer.publish(cfg, {}, path)
            save.assert_not_called()
            self.assertFalse((path / "PUBLISHED").exists())

    def test_offline_signatures_must_be_complete_and_match(self):
        cfg, meta = self.prepare_draft()
        signer.sign_release_manifests(cfg, self.root, meta)
        cfg.manifest_key = None
        docs = signer.manifest_paths(self.root)
        sigs = [doc.with_suffix(".external") for doc in docs]
        for doc, dest in zip(docs, sigs, strict=True):
            doc.with_suffix(".sig").rename(dest)
        args = SimpleNamespace(tag=self.root.name, sign_only=True, signature=sigs[0],
                               signature_v2=None, bridges_signature=sigs[2])
        with self.assertRaisesRegex(tb.VerifyError, "--signature-v2"):
            signer.cmd_publish(cfg, args)
        args.signature_v2 = sigs[0]
        with self.assertRaisesRegex(tb.VerifyError, "manifest-v2 signature"):
            signer.cmd_publish(cfg, args)
        self.assertFalse(any(doc.with_suffix(".sig").exists() for doc in docs))
        args.signature_v2 = sigs[1]
        with patch.object(signer, "GitHub") as github:
            self.assertEqual(signer.cmd_publish(cfg, args), 0)
            github.assert_not_called()
        for doc in docs:
            signer.verify_manifest_sig(cfg, doc, cfg.manifest_pub)

    def test_reject_damaged_or_missing_documents_before_github(self):
        cfg, meta = self.prepare_draft()
        signer.sign_release_manifests(cfg, self.root, meta)
        cfg.manifest_key = None
        signer.sign_release_manifests(cfg, self.root, meta)
        docs = signer.manifest_paths(self.root)
        with patch.object(signer, "GitHub") as github:
            for i, doc in enumerate(docs):
                with self.subTest(document=doc.relative_to(self.root)):
                    original = doc.read_bytes()
                    sig = doc.with_suffix(".sig")
                    signature = sig.read_bytes()
                    sig.write_bytes(docs[i - 1].with_suffix(".sig").read_bytes())
                    with self.assertRaises(tb.VerifyError):
                        signer.publish(cfg, {}, self.root)
                    sig.write_bytes(signature)
                    doc.write_bytes(original + b"\n")
                    with self.assertRaises(tb.VerifyError):
                        signer.publish(cfg, {}, self.root)
                    doc.unlink()
                    with self.assertRaises(tb.VerifyError):
                        signer.publish(cfg, {}, self.root)
                    doc.write_bytes(original)
                    github.assert_not_called()


if __name__ == "__main__":
    unittest.main()
