# kirika-sidecars

[English](README.md) | **简体中文**

Kirika 托管的 sidecar 二进制及其签名清单的发布仓库：Tor（来自 Tor Expert Bundle），以及出口节点向导部署到用户服务器上的 Naive Caddy（见 [`naive-caddy/`](naive-caddy/README.md)，tag `naive-caddy-v*`，不标为 latest）。

Tor 发布流程的脚本和工作流均在本仓库。macOS 文件经重签和公证，Windows 和 Linux 文件保留上游原始字节。

## 发布了什么

支持 Linux 的 Tor release（tag `tor-<Expert Bundle 版本>-<清单版本>`）包含：

| 资产 | 说明 |
|---|---|
| `manifest`、`manifest.sig` | 兼容清单，仅含 `macos-aarch64`、`macos-x86_64`、`windows-x86_64` |
| `manifest-v2`、`manifest-v2.sig` | 完整清单，在上述三个平台后追加 `linux-x86_64` 和 `linux-aarch64` |
| `bridges-manifest`、`bridges-manifest.sig` | 从已验证的 Tor Expert Bundle 提取的公开 obfs4 默认网桥与独立的 Ed25519 签名。自清单版本 `1796796093` 起提供 |
| `macos-aarch64-tor`、`macos-aarch64-libevent-2.1.7.dylib`、`macos-aarch64-lyrebird`（及 `macos-x86_64-*`） | Expert Bundle 里的同名文件，用 Developer ID Application（Team `745ZV5NNK8`）重签：hardened runtime、无 entitlement；已公证 |
| `tor.exe`、`lyrebird.exe` | Windows x86_64，与 Expert Bundle **逐字节相同**（没有 Authenticode 重签） |
| `linux-x86_64-tor`、`linux-x86_64-libevent-2.1.so.7`、`linux-x86_64-libcrypto.so.3`、`linux-x86_64-libssl.so.3`、`linux-x86_64-lyrebird` 及对应的 `linux-aarch64-*` | 每种架构的五个文件均与通过 OpenPGP 验证的上游包逐字节相同 |
| `geoip`、`geoip6` | 五个平台共用两份原始数据文件，每个文件只上传一次 |
| `licenses-tor-expert-bundle-<版本>.tar.gz` | 按 `<平台>/docs/` 保存各包的许可证，包含包内存在的 `zlib.txt` 等可选文本 |
| `tor-<tor 版本>.tar.gz` | tor 的源码发布包（Expert Bundle 的 tor 以 GPLv3 发布，这是对应源码） |

只发 obfs4 / webtunnel 需要的 lyrebird，不发 conjure、snowflake。

旧客户端遇到未知 `platform` 会拒绝整份清单，继续读取 [`releases/latest/download/manifest`](https://github.com/ShirabeNetwork/kirika-sidecars/releases/latest/download/manifest)。五平台版本发布后，Linux 客户端读取 [`releases/latest/download/manifest-v2`](https://github.com/ShirabeNetwork/kirika-sidecars/releases/latest/download/manifest-v2)。两份均使用 `kirika-sidecar-manifest` 格式，发布序号、可选过期时间、上游版本和原三个平台的文件记录完全一致。两份清单和独立网桥目录使用同一把 Ed25519 密钥分别签名，在各自的下载地址后加 `.sig` 即可获取对应的 64 字节原始签名。

## 怎么来的

```
GitHub Actions（extract-tor.yml，无任何签名凭据）
  └─ 从 dist.torproject.org 下载 Expert Bundle，用写死指纹的 Tor Browser Developers 密钥验 OpenPGP
     → 取出要发的文件 → Actions 产物 tor-pending-<版本>（文件 + pending.txt：版本、平台、路径、原始 SHA-256）
签名主机（非 root 账户 kirika-sign，systemd 定时器）
  └─ 取产物 → 自己重新从 dist.torproject.org 下载并验 OpenPGP，产物字节必须与之相同
     → rcodesign 用 Developer ID 重签 macOS 三个文件 → 公证（Apple notary，须 Accepted）
     → 用主机上的 Ed25519 私钥分别签署 manifest、manifest-v2 和 bridges-manifest → 发布 release
```

- [`docs/pipeline.md`](docs/pipeline.md)：流程细节、Tor 签名密钥的来源与核对方法、清单格式、安全考虑。
- [`docs/deploy.md`](docs/deploy.md)：签名主机上的部署、运维、续期与撤销。
- 代码：[`signer/`](signer/)（`tor_bundle.py` 共用；`extract.py` 是 CI 步骤；`signer.py` 是签名端），systemd unit 在 [`signer/systemd/`](signer/systemd/)。只用 Python 3.11 标准库 + `gpg`、`openssl`、`rcodesign`。离线测试命令为 `python3 -B -m unittest discover -s signer -v`。

## 清单签名公钥

Ed25519，hex：`babbd6195054e6b7e0a57918061bcab9b56369479917c5d8eb50061f54374c40`（SubjectPublicKeyInfo，Base64 DER：`MCowBQYDK2VwAyEAurvWGVBU5rfgpXkYBhvKubVjaUeZF8XY61AGH1Q3TEA=`）。私钥在签名主机上生成、只在那里（`kirika-sign` 的 secrets 目录，0600），Kirika 内置这把公钥，只接受它签的清单。核对：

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

## 自己核对

在 Linux 的空目录里先按上面的步骤验证三份清单。接着在 Bash 里运行以下命令，使用固定指纹的 Tor 主密钥验证两个 Linux 包的签名和已签名的校验表，再对照 `manifest-v2` 核对每个平台的七个文件。整个过程不会执行包里的二进制。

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
# Windows，复用前面的环境变量和已固定指纹的 Tor 密钥
b="tor-expert-bundle-windows-x86_64-$v.tar.gz"
curl -fsSLO "$dist/$b" -O "$dist/$b.asc"
gpgv --keyring "$PWD/tor-key.gpg" "$b.asc" "$b"
tar -xOzf "$b" tor/tor.exe | sha256sum   # 与 manifest 对比

# macOS：签名身份、hardened runtime、公证
codesign -dvvv macos-aarch64-tor          # Authority=Developer ID Application: … (745ZV5NNK8)，flags=0x10000(runtime)
spctl --assess --type install -vv macos-aarch64-tor   # source=Notarized Developer ID
```

重签只替换 Mach-O 的代码签名（签名区与 `__LINKEDIT` 大小），代码段不变。

## 许可证

**本仓库自己的脚本、工作流、systemd unit 与文档：Copyright (c) 2026 ShirabeNetwork. All rights reserved.** 公开只为让人能审计发布物是怎么来的；不授权复制、修改、再分发或以其他方式复用（见 [`LICENSE`](LICENSE)）。

发布的第三方二进制保留各自的许可证。Naive Caddy：Caddy 与 forwardproxy 为 Apache-2.0，所有链接进二进制的 Go 模块的许可证原文随每个 release 的 `THIRD_PARTY_LICENSES.txt` 发布。Tor：tor（BSD-3-Clause，Expert Bundle 的构建以 GPLv3 发布，见 [`LICENSES/GPL-3.0.txt`](LICENSES/GPL-3.0.txt)，每个 release 附对应源码包）、libevent、OpenSSL、zlib、lyrebird 及其依赖，原文在 [`LICENSES/tor-expert-bundle/`](LICENSES/tor-expert-bundle/)（取自 Expert Bundle 的 `docs/`，macOS 与 Windows 的 lyrebird 依赖不同，分开存放）。`LICENSES/` 下的文本不受上面的 All rights reserved 约束。本项目与 Tor Project 无隶属关系。
