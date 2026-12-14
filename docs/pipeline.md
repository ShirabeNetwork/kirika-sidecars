# 发布流程

## 1. 角色

| 位置 | 做什么 | 持有的凭据 |
|---|---|---|
| GitHub Actions `extract-tor.yml` | 找版本、下载 Expert Bundle、验 Tor 的 OpenPGP 签名、取出要发的文件、上传产物 `tor-pending-<版本>` | 只有工作流自己的 `GITHUB_TOKEN`（`contents: read`、`actions: read`），用来查该版本是否已发布 |
| 签名主机（netcup，账户 `kirika-sign`，nologin） | 取产物、**独立重新验证**、Developer ID 重签、公证、生成并签名清单、发布 release | Developer ID 私钥与证书、App Store Connect API key、细粒度 GitHub token（只限本仓库：Actions 读、Contents 读写）、清单签名私钥（Ed25519，`secrets/manifest-ed25519.key`，2026-11-21 在签名主机上生成）。全部只在签名主机，CI 里一个都没有 |

CI 被攻破的最坏结果是让签名端处理某个**真实、已签名**的 Tor 版本：签名端只用自己从 dist.torproject.org 下载并验过签的字节，产物里的字节必须与之逐字节相同，否则失败；版本不得低于已发布的版本；只接受本仓库 `main` 上 `extract-tor.yml` 由 `schedule` / `workflow_dispatch` 触发、成功结束的运行所产生的产物（fork PR 的运行即使能在本仓库留下产物也被忽略）。

## 2. Tor 签名密钥

Expert Bundle 由 "Tor Browser Developers (signing key) <torbrowser@torproject.org>" 签名，主密钥指纹：

```
EF6E 286D DA85 EA2A 4BA7  DE68 4E2C 6E87 9329 8290
```

写死在 `signer/tor_bundle.py` 的 `TOR_BROWSER_KEY_FPR`。来源与核对：

- Tor Project 的验证说明 <https://support.torproject.org/tbb/how-to-verify-signature/> 给出同一指纹，并用 WKD 取钥：`gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org`。
- 2026-11-21 在签名主机上经 WKD（`openpgpkey.torproject.org`）取到的主密钥即此指纹（rsa4096，2014-12-15 创建，到期 2030-11-18）；当前签名子密钥 `022D A248 432D 2A0E 0F54 E65E 316C 1FAC D62D 07D9`（2026-08-11 起，到期 2028-11-28）。
- 只钉主密钥：子密钥会轮换，主密钥到期日也会被延长，脚本每次运行都重新取钥（先 WKD，失败再 keys.openpgp.org），所以不会因为仓库里一份过期副本而失败。
- 判定：临时 keyring 里只能有这一把主密钥；`gpg --status-fd` 必须恰有一条 `GOODSIG` 与 `VALIDSIG`，且 `VALIDSIG` 的主密钥指纹等于上面的值；出现 `BADSIG` / `ERRSIG` / `EXPSIG` / `EXPKEYSIG` / `REVKEYSIG` / `NO_PUBKEY` 即失败。每个 bundle 都验两次：它自己的 `.asc`，以及它在已签名的 `sha256sums-signed-build.txt` 里的哈希。

如果 Tor Project 更换主密钥（会在上面的支持页与博客公告），需要人工核对后修改 `TOR_BROWSER_KEY_FPR`。

## 3. 版本与文件

- 版本：dist.torproject.org/torbrowser/ 下最新的稳定版本（`x.y[.z]`，不含 alpha），且 macOS aarch64 / x86_64、Windows x86_64、Linux x86_64 四个 Expert Bundle 及其 `.asc`、`sha256sums-signed-build.txt(.asc)` 都在（有的版本只有 Android / Linux）。手动运行可指定版本。
- tor / lyrebird 版本：CI 运行 Linux x86_64 bundle 的 `tor --version` / `lyrebird -version`（只在 CI runner 上执行下载的代码）；签名端**不执行**下载的二进制，只从 macOS / Windows 二进制里读嵌入的版本字符串（`(on Tor 0.4.9.16 …)`、`main.lyrebirdVersion=…`），必须与 CI 的结果一致、各平台一致。
- 发的文件（路径 = Kirika 清单路径，与 Expert Bundle 布局一致）：

| 平台 | 文件 | 处理 |
|---|---|---|
| `macos-aarch64`、`macos-x86_64` | `tor/tor`、`tor/libevent-2.1.7.dylib`、`tor/pluggable_transports/lyrebird` | `rcodesign sign --code-signature-flags runtime --for-notarization`，标识 `network.shirabe.kirika.sidecar.{tor,libevent,lyrebird}`；tor 与 libevent 同一身份（hardened runtime 的库校验要求同一 Team ID），无 entitlement |
| 同上 | `data/geoip`、`data/geoip6` | 原样 |
| `windows-x86_64` | `tor/tor.exe`、`tor/pluggable_transports/lyrebird.exe`、`data/geoip`、`data/geoip6` | 原样（无 Authenticode；Windows 的 tor.exe 是静态链接，不需要 DLL） |

不发 conjure-client、snowflake、`tor-gencert.exe`、`pt_config.json`、`torrc-defaults`。

## 4. 公证

macOS 的 6 个重签文件打成一个 zip，`rcodesign notary-submit --api-key-file … --wait` 提交，必须 `Accepted`；提交 id 写进清单注释、`build.json` 与 release 说明，公证日志（`notary-log.json`）留在签名主机的草稿目录。裸 Mach-O 不能 staple：Gatekeeper 需要时在线查询票据；Kirika 自己下载的文件没有 quarantine 属性，运行时只依赖代码签名本身（见 Kirika 报告）。

## 5. 清单

格式定稿在 Kirika 仓库 `crates/connection/tor/docs/design.md` §3（解析器 `tor_manifest`）。签名端生成：

```
kirika-sidecar-manifest
# …注释（来源、公证提交 id）
version <发布时的 Unix 秒；且大于上一个已发布版本>
[expires <Unix 秒>]            # 仅当设置 KIRIKA_MANIFEST_EXPIRES_DAYS
sidecar tor
upstream tor-expert-bundle <版本> tor <版本> lyrebird <版本>
platform macos-aarch64
file tor/tor <sha256> <字节数> https://github.com/ShirabeNetwork/kirika-sidecars/releases/download/<tag>/macos-aarch64-tor exec
…
```

- release 资产名：每个平台不同内容的文件加平台前缀（`macos-aarch64-tor`）；所有平台内容相同的（`geoip`、`geoip6`）只传一份。
- 每次构建从已经过 OpenPGP 验证的 macOS arm64 Expert Bundle 提取 `tor/pluggable_transports/pt_config.json` 中公开的 obfs4 默认网桥，按同一发布序号生成 `bridges/manifest`。发布前独立签名并验证，作为 `bridges-manifest` 与 `bridges-manifest.sig` 同步上传。缺失目录或版本不一致会阻止发布，旧草稿需要重建。
- 签名：Ed25519（RFC 8032 pure）对清单原始字节，`manifest.sig` 是 64 个原始字节：`openssl pkeyutl -sign -rawin -inkey <私钥> -in manifest -out manifest.sig`，签完用由私钥导出的公钥再验一次；设置了 `KIRIKA_MANIFEST_PUBKEY`（hex）时公钥必须与之相同。
- **清单签名私钥在签名主机上**（2026-11-21 仓库所有者决定，全自动发布）：`/home/kirika-sign/secrets/manifest-ed25519.key`（Ed25519 PEM，以 `kirika-sign` 生成，0600，从不离开该主机）；unit 设置 `KIRIKA_MANIFEST_KEY` 与 `KIRIKA_MANIFEST_PUBKEY=babbd6195054e6b7e0a57918061bcab9b56369479917c5d8eb50061f54374c40`（Kirika 内置的公钥），签名端只用与之相符的私钥签名。没有私钥文件且未设置 `KIRIKA_MANIFEST_KEY` 时，签名端在工作目录里留下完整的**未签名草稿**（资产、清单、说明），**不创建任何 release（也不建 draft release）**；配置私钥后下一次运行（或 `signer.py publish`）签名并发布最新的草稿。没公证的草稿（`build --no-notarize`）永远不能发布。
- 私钥也可以不放在签名主机：在别处分别对草稿的 `manifest` 和 `bridges/manifest` 签名（64 字节原始签名；用 minisign 兼容的 `kirika-sign sign -l` 时取 `.minisig` 第二行 base64 解码后的末 64 字节），再在签名主机上 `signer.py publish --signature <程序签名> --bridges-signature <网桥签名>`：签名先按 `KIRIKA_MANIFEST_PUBKEY` 用 openssl 验过才发布。

## 6. 发布

`publish`：建 draft release（tag `tor-<bundle>-<清单版本>`，指向默认分支）→ 上传全部资产 → 最后上传 `manifest`、`manifest.sig` → 转为正式 release 并设为 latest → 匿名下载两份清单及各自的签名，与本地逐字节比对。中途失败可重跑：仅跳过大小和 SHA-256 均一致的已上传资产。Kirika 取最新清单用 `…/releases/latest/download/manifest`（GitHub 重定向到 `release-assets.githubusercontent.com`，`tor_sidecar` 的下载层允许 https 重定向）。

## 7. 许可证

本仓库自己的脚本、工作流、unit 与文档：Copyright (c) 2026 ShirabeNetwork. All rights reserved.（见 `LICENSE`；不授权复用）。以下第三方内容不受此约束：

tor 的 Expert Bundle 构建以 GPLv3 发布（`tor --version`：“This build of Tor is covered by the GNU General Public License”）。每个 release 附带 tor 源码发布包（dist.torproject.org 的 `tor-<版本>.tar.gz`，按同目录的 `.sha256sum` 核对，仅 TLS 认证）与各 bundle `docs/` 的许可证文本；仓库里另存 `LICENSES/`。

---

Copyright (c) 2026 ShirabeNetwork. All rights reserved.
