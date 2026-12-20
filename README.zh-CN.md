# kirika-sidecars

[English](README.md) | **简体中文**

Kirika 托管的 sidecar 二进制及其签名清单的发布仓库：Tor（来自 Tor Expert Bundle），以及出口节点向导部署到用户服务器上的 Naive Caddy（见 [`naive-caddy/`](naive-caddy/README.md)，tag `naive-caddy-v*`，不标为 latest）。

*Signed, notarized redistribution of the Tor Expert Bundle binaries used by Kirika. Everything that
produces a release lives in this repository so that anyone can audit how the published bytes were made.*

## 发布了什么

每个 Tor release（tag `tor-<Expert Bundle 版本>-<清单版本>`）包含：

| 资产 | 说明 |
|---|---|
| `manifest`、`manifest.sig` | Kirika sidecar 清单与它的 Ed25519 签名（64 字节原始签名）。格式见下文 |
| `bridges-manifest`、`bridges-manifest.sig` | 从已验证的 Tor Expert Bundle 提取的公开 obfs4 默认网桥与独立的 Ed25519 签名。自清单版本 `1796796093` 起提供 |
| `macos-aarch64-tor`、`macos-aarch64-libevent-2.1.7.dylib`、`macos-aarch64-lyrebird`（及 `macos-x86_64-*`） | Expert Bundle 里的同名文件，用 Developer ID Application（Team `745ZV5NNK8`）重签：hardened runtime、无 entitlement；已公证 |
| `tor.exe`、`lyrebird.exe` | Windows x86_64，与 Expert Bundle **逐字节相同**（没有 Authenticode 重签） |
| `geoip`、`geoip6` | Expert Bundle 的 `data/geoip*`，未改动 |
| `licenses-tor-expert-bundle-<版本>.tar.gz` | 各平台 bundle `docs/` 里的许可证文本 |
| `tor-<tor 版本>.tar.gz` | tor 的源码发布包（Expert Bundle 的 tor 以 GPLv3 发布，这是对应源码） |

只发 obfs4 / webtunnel 需要的 lyrebird，不发 conjure、snowflake。最新清单：
`https://github.com/ShirabeNetwork/kirika-sidecars/releases/latest/download/manifest`（`.sig` 同理）。

## 怎么来的

```
GitHub Actions（extract-tor.yml，无任何签名凭据）
  └─ 从 dist.torproject.org 下载 Expert Bundle，用写死指纹的 Tor Browser Developers 密钥验 OpenPGP
     → 取出要发的文件 → Actions 产物 tor-pending-<版本>（文件 + pending.txt：版本、平台、路径、原始 SHA-256）
签名主机（非 root 账户 kirika-sign，systemd 定时器）
  └─ 取产物 → 自己重新从 dist.torproject.org 下载并验 OpenPGP，产物字节必须与之相同
     → rcodesign 用 Developer ID 重签 macOS 三个文件 → 公证（Apple notary，须 Accepted）
     → 生成清单 → 用签名主机上的 Ed25519 私钥签清单（全自动）→ 发布 release
```

- [`docs/pipeline.md`](docs/pipeline.md)：流程细节、Tor 签名密钥的来源与核对方法、清单格式、安全考虑。
- [`docs/deploy.md`](docs/deploy.md)：签名主机上的部署、运维、续期与撤销。
- 代码：[`signer/`](signer/)（`tor_bundle.py` 共用；`extract.py` 是 CI 步骤；`signer.py` 是签名端），systemd unit 在 [`signer/systemd/`](signer/systemd/)。只用 Python 3.11 标准库 + `gpg`、`openssl`、`rcodesign`。

## 自己核对

```sh
# 清单里的 Windows / geoip 文件与 Expert Bundle 相同：
curl -LO https://dist.torproject.org/torbrowser/<版本>/tor-expert-bundle-windows-x86_64-<版本>.tar.gz{,.asc}
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
gpg --verify tor-expert-bundle-windows-x86_64-<版本>.tar.gz.asc
tar xzf tor-expert-bundle-windows-x86_64-<版本>.tar.gz && shasum -a 256 tor/tor.exe   # 与 manifest 对比

# macOS：签名身份、hardened runtime、公证
codesign -dvvv macos-aarch64-tor          # Authority=Developer ID Application: … (745ZV5NNK8)，flags=0x10000(runtime)
spctl --assess --type install -vv macos-aarch64-tor   # source=Notarized Developer ID
```

重签只替换 Mach-O 的代码签名（签名区与 `__LINKEDIT` 大小），代码段不变。

## 清单签名公钥

Ed25519，hex：`babbd6195054e6b7e0a57918061bcab9b56369479917c5d8eb50061f54374c40`（PEM：`MCowBQYDK2VwAyEAurvWGVBU5rfgpXkYBhvKubVjaUeZF8XY61AGH1Q3TEA=`）。私钥在签名主机上生成、只在那里（`kirika-sign` 的 secrets 目录，0600），Kirika 内置这把公钥，只接受它签的清单。核对：

```sh
printf '%s' MCowBQYDK2VwAyEAurvWGVBU5rfgpXkYBhvKubVjaUeZF8XY61AGH1Q3TEA= | base64 -d > pub.der
openssl pkey -pubin -inform DER -in pub.der -out pub.pem
openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in manifest -sigfile manifest.sig
```

## 许可证

**本仓库自己的脚本、工作流、systemd unit 与文档：Copyright (c) 2026 ShirabeNetwork. All rights reserved.** 公开只为让人能审计发布物是怎么来的；不授权复制、修改、再分发或以其他方式复用（见 [`LICENSE`](LICENSE)）。

发布的第三方二进制保留各自的许可证。Naive Caddy：Caddy 与 forwardproxy 为 Apache-2.0，所有链接进二进制的 Go 模块的许可证原文随每个 release 的 `THIRD_PARTY_LICENSES.txt` 发布。Tor：tor（BSD-3-Clause，Expert Bundle 的构建以 GPLv3 发布，见 [`LICENSES/GPL-3.0.txt`](LICENSES/GPL-3.0.txt)，每个 release 附对应源码包）、libevent、OpenSSL、zlib、lyrebird 及其依赖，原文在 [`LICENSES/tor-expert-bundle/`](LICENSES/tor-expert-bundle/)（取自 Expert Bundle 的 `docs/`，macOS 与 Windows 的 lyrebird 依赖不同，分开存放）。`LICENSES/` 下的文本不受上面的 All rights reserved 约束。本项目与 Tor Project 无隶属关系。
