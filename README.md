# kirika-sidecars

**English** | [简体中文](README.zh-CN.md)

Distribution repository for signed sidecar binaries and manifests managed by **Kirika**:

- **Tor Expert Bundle** (signed, Apple-notarized macOS builds + byte-identical Windows builds + signed manifests, tag `tor-<bundle-version>-<manifest-version>`)
- **Naive Caddy** prebuilt static Linux (`amd64` / `arm64`) server binaries deployed by Kirika's exit-node wizard (see [`naive-caddy/README.md`](naive-caddy/README.md), tag `naive-caddy-v*`, published with `--latest=false`)

*Everything that produces a release lives in this repository so anyone can independently audit how every published byte was built and signed.*

## What Is Published (Tor Releases)

Each Tor release (`tor-<Expert Bundle version>-<manifest version>`) includes:

| Asset | Description |
|---|---|
| `manifest`, `manifest.sig` | Kirika sidecar manifest and its raw 64-byte Ed25519 signature. |
| `bridges-manifest`, `bridges-manifest.sig` | Public default `obfs4` bridges extracted from the verified Tor Expert Bundle with an independent Ed25519 signature (since manifest version `1796796093`). |
| `macos-aarch64-tor`, `macos-aarch64-libevent-2.1.7.dylib`, `macos-aarch64-lyrebird` (and `macos-x86_64-*`) | Exact files from the Tor Expert Bundle, re-signed with Developer ID Application (Team `745ZV5NNK8`, hardened runtime, zero entitlements) and Apple-notarized. |
| `tor.exe`, `lyrebird.exe` | Windows `x86_64` binaries, **byte-for-byte identical** to the upstream Tor Expert Bundle (no Authenticode re-signing). |
| `geoip`, `geoip6` | Unmodified `data/geoip` and `data/geoip6` from the Tor Expert Bundle. |
| `licenses-tor-expert-bundle-<version>.tar.gz` | License texts from `docs/` of each platform bundle. |
| `tor-<tor version>.tar.gz` | Upstream Tor source tarball (the Tor Expert Bundle build is distributed under GPLv3; this is the corresponding complete source). |

Only `lyrebird` (for `obfs4` and `webtunnel`) is packaged — `conjure` and `snowflake` are excluded.

Latest manifest URL:
`https://github.com/ShirabeNetwork/kirika-sidecars/releases/latest/download/manifest` (and `.sig`).

## How Releases Are Built

```text
GitHub Actions (extract-tor.yml — holds zero signing credentials)
  └─ Downloads Tor Expert Bundles from dist.torproject.org and verifies OpenPGP against the pinned Tor Browser Developers key
     → Extracts required files → Uploads workflow artifact tor-pending-<version> (files + pending.txt with version, platform, paths, SHA-256)

Dedicated Signing Host (non-root account kirika-sign, systemd timer)
  └─ Fetches artifact → Independently re-downloads from dist.torproject.org and re-verifies OpenPGP (artifact bytes must match 100%)
     → Re-signs macOS binaries with rcodesign (Developer ID) → Submits to Apple Notary Service (must return Accepted)
     → Generates manifest & bridges-manifest → Signs both with the host-only Ed25519 key → Publishes GitHub Release
```

- Pipeline architecture, Tor key pinning, manifest format, and security model: [`docs/pipeline.md`](docs/pipeline.md)
- Signing host deployment, operations, key rotation, and revocation: [`docs/deploy.md`](docs/deploy.md)
- Source code: [`signer/`](signer/) (`tor_bundle.py`, `extract.py`, `signer.py`, `test_bridge_catalog.py`) and systemd units in [`signer/systemd/`](signer/systemd/). Uses only the Python 3.11 standard library plus `gpg`, `openssl`, and `rcodesign`.

## Independent Verification

```sh
# Windows / geoip assets are byte-identical to upstream Tor Expert Bundle:
curl -LO https://dist.torproject.org/torbrowser/<version>/tor-expert-bundle-windows-x86_64-<version>.tar.gz{,.asc}
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
gpg --verify tor-expert-bundle-windows-x86_64-<version>.tar.gz.asc
tar xzf tor-expert-bundle-windows-x86_64-<version>.tar.gz && shasum -a 256 tor/tor.exe   # compare with manifest

# macOS: Developer ID identity, hardened runtime, and Apple notarization
codesign -dvvv macos-aarch64-tor          # Authority=Developer ID Application: ... (745ZV5NNK8), flags=0x10000(runtime)
spctl --assess --type install -vv macos-aarch64-tor   # source=Notarized Developer ID
```

Re-signing replaces only the Mach-O code signature (`__LINKEDIT` signature blob); executable code segments remain untouched.

## Manifest Signing Public Key

Ed25519 hex:
`babbd6195054e6b7e0a57918061bcab9b56369479917c5d8eb50061f54374c40`

SubjectPublicKeyInfo (Base64 DER):
`MCowBQYDK2VwAyEAurvWGVBU5rfgpXkYBhvKubVjaUeZF8XY61AGH1Q3TEA=`

The private key was generated on the signing host (`kirika-sign` secrets directory, mode `0600`) and never leaves it. Kirika embeds this public key and accepts manifests signed only by it:

```sh
printf '%s' MCowBQYDK2VwAyEAurvWGVBU5rfgpXkYBhvKubVjaUeZF8XY61AGH1Q3TEA= | base64 -d > pub.der
openssl pkey -pubin -inform DER -in pub.der -out pub.pem
openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in manifest -sigfile manifest.sig
```

## License

**Scripts, workflows, systemd units, and documentation authored in this repository: Copyright (c) 2026 ShirabeNetwork. All rights reserved.** This repository is public strictly for auditability of published releases; no permission is granted to copy, modify, redistribute, or reuse these files (see [`LICENSE`](LICENSE)).

Published third-party binaries retain their respective licenses:
- **Naive Caddy**: Caddy and `forwardproxy` are licensed under Apache-2.0; full license texts of all linked Go modules ship in `THIRD_PARTY_LICENSES.txt` with every release.
- **Tor**: `tor` (BSD-3-Clause; Tor Expert Bundle builds are distributed under GPLv3 — see [`LICENSES/GPL-3.0.txt`](LICENSES/GPL-3.0.txt) and the corresponding source tarball in each release), `libevent`, OpenSSL, `zlib`, `lyrebird`, and their dependencies (license texts archived under [`LICENSES/tor-expert-bundle/`](LICENSES/tor-expert-bundle/)). Files under `LICENSES/` are excluded from the repository's All Rights Reserved notice. This project is not affiliated with the Tor Project.
