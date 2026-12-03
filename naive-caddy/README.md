# Pinned Naive Caddy build

Used by Kirika's exit-node wizard: Kirika pins the release URLs and SHA-256 of these assets; the deployment agent downloads them on the user's server and verifies the hash before running anything. Moved here from the private Kirika repository on 2026-12-03 so the assets are publicly downloadable and the build is auditable.

## Lockfile

Authoritative version pins for prebuilt NaiveProxy server binaries (`caddy` + `klzgrad/forwardproxy` naive fork + `caddy-dns/cloudflare`) produced by [`.github/workflows/build-naive-caddy.yml`](../.github/workflows/build-naive-caddy.yml).

Exit-node deployments download these prebuilt static Linux binaries and verify `SHA256SUMS.txt` instead of compiling on target servers.

## Lockfile Fields (`versions.json`)

| Field | Purpose | Pinning Policy |
| --- | --- | --- |
| `release_version` | Default binary version suffix (e.g. `v2.11.9-naive.1`); GitHub Release tag is `naive-caddy-<release_version>` | Explicit version string |
| `go_version` | Exact Go toolchain version (`GOTOOLCHAIN=local`, matched to Caddy `go.mod`) | Exact `major.minor.patch` |
| `xcaddy_version` | `github.com/caddyserver/xcaddy` release tag | Exact `vX.Y.Z` tag (never `@latest`) |
| `caddy_version` | `github.com/caddyserver/caddy/v2` release tag | Exact `v2.X.Y` tag |
| `forwardproxy_commit` | `github.com/klzgrad/forwardproxy` commit on branch `naive` | Full 40-char commit SHA (never a moving branch name) |
| `caddy_dns_cloudflare_version` | `github.com/caddy-dns/cloudflare` release tag (`caddy_dns_cloudflare_commit` records its audited SHA) | Exact `vX.Y.Z` tag or 40-char commit SHA |
| `architectures` | Target Linux `GOARCH` matrix (`amd64`, `arm64`) | Static `CGO_ENABLED=0` binaries |

## Triggering Builds

- **Automatic dry-run build**: Pushing changes to anything under `naive-caddy/` or `.github/workflows/build-naive-caddy.yml` on `main` builds both architectures, smoke-tests `linux/amd64` with a Caddy JSON config (HTTP/2 only + `forward_proxy`), and uploads artifacts with `SHA256SUMS.txt` (does not publish a Release).
- **Manual build / artifact check**:
  ```bash
  gh workflow run build-naive-caddy.yml --ref main
  ```
- **Manual GitHub Release publish**:
  ```bash
  gh workflow run build-naive-caddy.yml --ref main \
    -f release_tag=v2.11.9-naive.1 \
    -f publish_release=true
  ```
- **Tag-triggered Release publish**: Pushing a tag matching `naive-caddy-v*` builds, smoke-tests, and publishes the matching GitHub Release.
- Releases are published with `--latest=false`: `releases/latest` must stay on the newest Tor manifest release, which Kirika's Tor sidecar installer reads.

## Release assets

| Asset | Content |
|---|---|
| `caddy-naive-<version>-linux-amd64`, `-linux-arm64` | static Caddy with forwardproxy (naive) and caddy-dns/cloudflare |
| `SHA256SUMS.txt` | SHA-256 of the two binaries |
| `versions.json` | the lockfile the release was built from |
| `THIRD_PARTY_LICENSES.txt` | licence texts of the Go toolchain and every Go module linked into the binary (`collect_licenses.py`; the build fails if one is missing) |

## Smoke Test Contract

Every build validates the `linux/amd64` binary before packaging:

1. `version` succeeds.
2. `list-modules` includes `http.handlers.forward_proxy` and `dns.providers.cloudflare`.
3. `validate --config /tmp/smoke-naive.json` passes using a native **Caddy JSON** configuration (never Caddyfile) with `protocols: ["h1", "h2"]` (HTTP/2 only; Naive QUIC is unsupported by Kirika) and `forward_proxy` (`probe_resistance`, `hide_ip`, `hide_via`, `auth_credentials`).
