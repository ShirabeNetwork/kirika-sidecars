# kirika-sidecars

**English** | [简体中文](README.zh-CN.md)

Distribution repository for signed sidecar binaries and manifests managed by **Kirika**:

- **Tor Expert Bundle** (Apple-notarized macOS builds, unchanged Windows and Linux builds, signed manifests, tag `tor-<bundle-version>-<manifest-version>`)
- **Naive Caddy** prebuilt static Linux (`amd64` / `arm64`) server binaries deployed by Kirika's exit-node wizard (see [`naive-caddy/README.md`](naive-caddy/README.md), tag `naive-caddy-v*`, published with `--latest=false`)

*Everything that produces a release lives in this repository so anyone can independently audit how every published byte was built and signed.*

## What Is Published (Tor Releases)

Tor releases built with Linux support include the following assets.

| Asset | Description |
|---|---|
| `manifest`, `manifest.sig` | Legacy manifest for `macos-aarch64`, `macos-x86_64` and `windows-x86_64` only. |
| `manifest-v2`, `manifest-v2.sig` | Full manifest with the same three platforms plus `linux-x86_64` and `linux-aarch64`. |
| `bridges-manifest`, `bridges-manifest.sig` | Public default `obfs4` bridges extracted from the verified Tor Expert Bundle with an independent Ed25519 signature (since manifest version `1796796093`). |
| `macos-aarch64-tor`, `macos-aarch64-libevent-2.1.7.dylib`, `macos-aarch64-lyrebird` (and `macos-x86_64-*`) | Exact files from the Tor Expert Bundle, re-signed with Developer ID Application (Team `745ZV5NNK8`, hardened runtime, zero entitlements) and Apple-notarized. |
| `tor.exe`, `lyrebird.exe` | Windows `x86_64` binaries, **byte-for-byte identical** to the upstream Tor Expert Bundle (no Authenticode re-signing). |
| `linux-x86_64-tor`, `linux-x86_64-libevent-2.1.so.7`, `linux-x86_64-libcrypto.so.3`, `linux-x86_64-libssl.so.3`, `linux-x86_64-lyrebird` and corresponding `linux-aarch64-*` assets | All five files per architecture are byte-identical to the OpenPGP-verified bundle. |
| `geoip`, `geoip6` | One unmodified copy of each data file shared by all five platforms. |
| `licenses-tor-expert-bundle-<version>.tar.gz` | License texts from each bundle under `<platform>/docs/`, including optional files such as `zlib.txt`. |
| `tor-<tor version>.tar.gz` | Upstream Tor source tarball (the Tor Expert Bundle build is distributed under GPLv3; this is the corresponding complete source). |

Only `lyrebird` (for `obfs4` and `webtunnel`) is packaged — `conjure` and `snowflake` are excluded.

Older clients reject unknown `platform` lines. They must keep using
[`releases/latest/download/manifest`](https://github.com/ShirabeNetwork/kirika-sidecars/releases/latest/download/manifest).
Linux clients use [`releases/latest/download/manifest-v2`](https://github.com/ShirabeNetwork/kirika-sidecars/releases/latest/download/manifest-v2)
once a five-platform release is available. Both use the same `kirika-sidecar-manifest`
format, version, optional expiry, upstream versions and identical file records for
the three shared platforms. Append `.sig` to each URL for its own raw 64-byte
Ed25519 signature. The same key signs both documents and the separate bridge catalog.

## How Releases Are Built

```text
GitHub Actions (extract-tor.yml — holds zero signing credentials)
  └─ Downloads Tor Expert Bundles from dist.torproject.org and verifies OpenPGP against the pinned Tor Browser Developers key
     → Extracts required files → Uploads workflow artifact tor-pending-<version> (files + pending.txt with version, platform, paths, SHA-256)

Dedicated Signing Host (non-root account kirika-sign, systemd timer)
  └─ Fetches artifact → Independently re-downloads from dist.torproject.org and re-verifies OpenPGP (artifact bytes must match 100%)
     → Re-signs macOS binaries with rcodesign (Developer ID) → Submits to Apple Notary Service (must return Accepted)
     → Signs manifest, manifest-v2 and bridges-manifest with the host-only Ed25519 key → Publishes GitHub Release
```

- Pipeline architecture, Tor key pinning, manifest format, and security model: [`docs/pipeline.md`](docs/pipeline.md)
- Signing host deployment, operations, key rotation, and revocation: [`docs/deploy.md`](docs/deploy.md)
- Source code: [`signer/`](signer/) and systemd units in [`signer/systemd/`](signer/systemd/). Uses only the Python 3.11 standard library plus `gpg`, `openssl`, and `rcodesign`. Run the offline tests with `python3 -B -m unittest discover -s signer -v`.

## Manifest Signing Public Key

Ed25519 hex:
`babbd6195054e6b7e0a57918061bcab9b56369479917c5d8eb50061f54374c40`

SubjectPublicKeyInfo (Base64 DER):
`MCowBQYDK2VwAyEAurvWGVBU5rfgpXkYBhvKubVjaUeZF8XY61AGH1Q3TEA=`

The private key was generated on the signing host (`kirika-sign` secrets directory, mode `0600`) and never leaves it. Kirika embeds this public key and accepts manifests signed only by it:

```sh
set -e
printf '%s' MCowBQYDK2VwAyEAurvWGVBU5rfgpXkYBhvKubVjaUeZF8XY61AGH1Q3TEA= | base64 -d > pub.der
openssl pkey -pubin -inform DER -in pub.der -out pub.pem
base=https://github.com/ShirabeNetwork/kirika-sidecars/releases/latest/download
for m in manifest manifest-v2 bridges-manifest; do
  curl -fsSLO "$base/$m" -O "$base/$m.sig"
  openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in "$m" -sigfile "$m.sig"
done
```

## Independent Verification

In an empty directory on Linux, first verify the manifests with the public key
above. Then run this Bash block to check both Linux bundles against the pinned
Tor key and compare all seven files per platform with the signed manifest.
No downloaded binary is executed.

```bash
set -euo pipefail
v=$(awk '$1 == "upstream" {print $3}' manifest-v2)
dist="https://dist.torproject.org/torbrowser/$v"
export GNUPGHOME="$(mktemp -d)"
gpg --auto-key-locate clear,nodefault,wkd --locate-keys torbrowser@torproject.org
gpg --export EF6E286DDA85EA2A4BA7DE684E2C6E8793298290 > tor-key.gpg
sums=sha256sums-signed-build.txt
curl -fsSLO "$dist/$sums" -O "$dist/$sums.asc"
gpgv --keyring "$PWD/tor-key.gpg" "$sums.asc" "$sums"
for p in linux-x86_64 linux-aarch64; do
  b="tor-expert-bundle-$p-$v.tar.gz"
  curl -fsSLO "$dist/$b" -O "$dist/$b.asc"
  gpgv --keyring "$PWD/tor-key.gpg" "$b.asc" "$b"
  awk -v b="$b" '$2 == b' "$sums" | sha256sum -c -
  mkdir "$p"
  tar -xzf "$b" -C "$p" tor/tor tor/libevent-2.1.so.7 tor/libcrypto.so.3 \
    tor/libssl.so.3 tor/pluggable_transports/lyrebird data/geoip data/geoip6
  awk -v p="$p" '$1=="platform" {use=($2==p)} use && $1=="file" {print $3 "  " $2; n++}
    END {if (n!=7) exit 1}' manifest-v2 | (cd "$p" && sha256sum -c -)
done
```

```sh
# Windows, using the same shell and pinned Tor key
b="tor-expert-bundle-windows-x86_64-$v.tar.gz"
curl -fsSLO "$dist/$b" -O "$dist/$b.asc"
gpgv --keyring "$PWD/tor-key.gpg" "$b.asc" "$b"
tar -xOzf "$b" tor/tor.exe | sha256sum   # compare with manifest

# macOS: Developer ID identity, hardened runtime, and Apple notarization
codesign -dvvv macos-aarch64-tor          # Authority=Developer ID Application: ... (745ZV5NNK8), flags=0x10000(runtime)
spctl --assess --type install -vv macos-aarch64-tor   # source=Notarized Developer ID
```

Re-signing replaces only the Mach-O code signature (`__LINKEDIT` signature blob); executable code segments remain untouched.

## License

**Scripts, workflows, systemd units, and documentation authored in this repository: Copyright (c) 2026 ShirabeNetwork. All rights reserved.** This repository is public strictly for auditability of published releases; no permission is granted to copy, modify, redistribute, or reuse these files (see [`LICENSE`](LICENSE)).

Published third-party binaries retain their respective licenses:
- **Naive Caddy**: Caddy and `forwardproxy` are licensed under Apache-2.0; full license texts of all linked Go modules ship in `THIRD_PARTY_LICENSES.txt` with every release.
- **Tor**: `tor` (BSD-3-Clause; Tor Expert Bundle builds are distributed under GPLv3 — see [`LICENSES/GPL-3.0.txt`](LICENSES/GPL-3.0.txt) and the corresponding source tarball in each release), `libevent`, OpenSSL, `zlib`, `lyrebird`, and their dependencies (license texts archived under [`LICENSES/tor-expert-bundle/`](LICENSES/tor-expert-bundle/)). Files under `LICENSES/` are excluded from the repository's All Rights Reserved notice. This project is not affiliated with the Tor Project.
