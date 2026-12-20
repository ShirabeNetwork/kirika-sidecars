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

- 版本选自 dist.torproject.org/torbrowser/ 下最新的完整稳定版。macOS 和 Linux 的 aarch64 / x86_64 以及 Windows x86_64 共五个 Expert Bundle、各自的 `.asc` 和 `sha256sums-signed-build.txt(.asc)` 必须齐全。手动运行可指定版本。
- CI 每个平台只下载一次，复用已验证的 `linux-x86_64` 包，在独立目录运行 `tor --version` / `lyrebird -version`。签名端**不执行**下载的代码，只从五个平台的二进制里读嵌入的版本字符串（`(on Tor 0.4.9.18 …)`、`main.lyrebirdVersion=…`），必须与 CI 的结果一致、各平台一致。
- CI 在 Ubuntu runner 上先运行 `python3 -B -m unittest discover -s signer -v`，再生成一个压缩级别为 6 的产物。16.0.4 的本地提取实测约 260 MiB，ZIP 约 74 MiB。工作流超时为 30 分钟，签名端限制每个上游包 200 MiB、产物 ZIP 400 MiB。
- 发的文件（路径 = Kirika 清单路径，与 Expert Bundle 布局一致）：

| 平台 | 文件 | 处理 |
|---|---|---|
| `macos-aarch64`、`macos-x86_64` | `tor/tor`、`tor/libevent-2.1.7.dylib`、`tor/pluggable_transports/lyrebird` | `rcodesign sign --code-signature-flags runtime --for-notarization`，标识 `network.shirabe.kirika.sidecar.{tor,libevent,lyrebird}`；tor 与 libevent 同一身份（hardened runtime 的库校验要求同一 Team ID），无 entitlement |
| `windows-x86_64` | `tor/tor.exe`、`tor/pluggable_transports/lyrebird.exe` | 原样（无 Authenticode，Windows 的 tor.exe 是静态链接，不需要 DLL） |
| `linux-x86_64`、`linux-aarch64` | `tor/tor`、`tor/libevent-2.1.so.7`、`tor/libcrypto.so.3`、`tor/libssl.so.3`、`tor/pluggable_transports/lyrebird` | 保留 OpenPGP 验证过的上游字节，五项均标记 `exec`，不做 Apple 重签 |
| 全部五个平台 | `data/geoip`、`data/geoip6` | 原样，无 `exec`，同名数据内容必须一致 |

CI 的 `pending.txt` 包含五条 `bundle` 和 28 条 `file`，文件保存在 `<平台>/<路径>`。签名端独立下载五个包，逐一核对包名和摘要、文件集合、大小、SHA-256、执行标记、重签标识与实际文件内容。Linux 和 Windows 的重签标识均为 `-`。

不发 conjure-client、snowflake、`tor-gencert.exe`、`pt_config.json`、`torrc-defaults`。

## 4. 公证

macOS 的 6 个重签文件打成一个 zip，`rcodesign notary-submit --api-key-file … --wait` 提交，必须 `Accepted`；提交 id 写进清单注释、`build.json` 与 release 说明，公证日志（`notary-log.json`）留在签名主机的草稿目录。裸 Mach-O 不能 staple：Gatekeeper 需要时在线查询票据；Kirika 自己下载的文件没有 quarantine 属性，运行时只依赖代码签名本身（见 Kirika 报告）。

## 5. 清单

格式定稿在 Kirika 仓库 `crates/connection/tor/docs/design.md` §3（解析器 `tor_manifest`）。旧解析器看到任何未知平台会以 `LineError::Platform` 拒绝整份清单。为此同一 release 并行提供两个入口。

| 入口及签名 | 平台顺序 | 文件记录 |
|---|---|---|
| `releases/latest/download/manifest`、`manifest.sig` | 仅 `macos-aarch64` → `macos-x86_64` → `windows-x86_64` | 14 |
| `releases/latest/download/manifest-v2`、`manifest-v2.sig` | 上述三个平台 → `linux-x86_64` → `linux-aarch64` | 28 |

两份清单复用同一段头部与相同的平台段。`-v2` 仅区分下载文件名，格式、`version`、可选的 `expires`、`upstream` 均相同。旧清单中的每条文件记录（路径、SHA-256、大小、固定 tag 的 HTTPS URL、执行标志）在完整清单中保持不变。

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

- macOS / Linux 二进制的资产名为 `<平台>-<文件名>`，例如 `linux-x86_64-libevent-2.1.so.7`、`linux-aarch64-libssl.so.3`。Windows 沿用 `tor.exe`、`lyrebird.exe`。仅 `geoip`、`geoip6` 跨平台各传一份。共 20 个运行时资产。
- 每次构建从已经过 OpenPGP 验证的 macOS arm64 Expert Bundle 提取 `tor/pluggable_transports/pt_config.json` 中公开的 obfs4 默认网桥，按同一发布序号生成 `bridges/manifest`。发布前独立签名并验证，作为 `bridges-manifest` 与 `bridges-manifest.sig` 同步上传。缺失目录或版本不一致会阻止发布，旧草稿需要重建。
- 构建时把两份 sidecar 清单和网桥目录的 SHA-256 写入 `build.json`。签名前核对草稿，缺失或内容变化即中止。三份文档均用同一把 Ed25519 密钥分别签署原始字节，各自的 `.sig` 为 64 个原始字节。签完用由私钥导出的公钥逐一复验。设置了 `KIRIKA_MANIFEST_PUBKEY`（hex）时公钥必须与之相同。
- **清单签名私钥在签名主机上**（2026-11-21 仓库所有者决定，全自动发布）：`/home/kirika-sign/secrets/manifest-ed25519.key`（Ed25519 PEM，以 `kirika-sign` 生成，0600，从不离开该主机）；unit 设置 `KIRIKA_MANIFEST_KEY` 与 `KIRIKA_MANIFEST_PUBKEY=babbd6195054e6b7e0a57918061bcab9b56369479917c5d8eb50061f54374c40`（Kirika 内置的公钥），签名端只用与之相符的私钥签名。没有私钥文件且未设置 `KIRIKA_MANIFEST_KEY` 时，签名端在工作目录里留下完整的**未签名草稿**（资产、清单、说明），**不创建任何 release（也不建 draft release）**；配置私钥后下一次运行（或 `signer.py publish`）签名并发布最新的草稿。没公证的草稿（`build --no-notarize`）永远不能发布。
- 离线签名时，在别处分别签署草稿的 `manifest`、`manifest-v2` 和 `bridges/manifest`。三份原始签名须一次性交给 `signer.py publish --signature manifest.sig --signature-v2 manifest-v2.sig --bridges-signature bridges-manifest.sig`。程序先按 `KIRIKA_MANIFEST_PUBKEY` 验过全部三份，再写入草稿。加 `--sign-only` 可只签名和验证，跳过 GitHub 发布。

## 6. 发布

`publish` 创建指向默认分支的 draft release（tag `tor-<bundle>-<清单版本>`）。上传运行时文件、许可证、源码与已签名网桥目录后，再上传 `manifest`、`manifest.sig`、`manifest-v2`、`manifest-v2.sig`。全部上传后将 release 转为正式并设为 latest。按 tag 匿名回读三份清单及各自签名，六个文件都和本地一致才更新发布状态。草稿上传中断可重试，仅跳过大小和 SHA-256 均一致的已上传资产。

独立核对可按 [README 的公钥和 Linux 验证命令](../README.zh-CN.md#清单签名公钥) 验证清单、两份上游包及文件。若还要核对实际发布的 Linux 下载文件，在同一目录运行以下 Bash 命令。它只使用已验签清单里的固定版本 URL。

```bash
set -euo pipefail
awk '$1=="platform" {p=$2} $1=="file" && p ~ /^linux-(x86_64|aarch64)$/ {print p, $2, $5}' manifest-v2 |
while read -r platform path url; do
  curl --proto '=https' -fsSL "$url" | cmp - "$platform/$path"
done
```

## 7. 许可证

本仓库自己的脚本、工作流、unit 与文档：Copyright (c) 2026 ShirabeNetwork. All rights reserved.（见 `LICENSE`；不授权复用）。以下第三方内容不受此约束：

tor 的 Expert Bundle 构建以 GPLv3 发布（`tor --version`：“This build of Tor is covered by the GNU General Public License”）。每个 release 附带 tor 源码发布包（dist.torproject.org 的 `tor-<版本>.tar.gz`，按同目录的 `.sha256sum` 核对，仅 TLS 认证）。CI 将存在的 `LICENSE_DOCS` 文件放在 `licenses/<平台>/`，签名端直接从重新验证的五个包收集，写入 `licenses-tor-expert-bundle-<版本>.tar.gz` 的 `<平台>/docs/`。16.0.4 的两个 Linux 包均有 tor、libevent、openssl、lyrebird 文本，aarch64 另有 zlib 文本。

---

Copyright (c) 2026 ShirabeNetwork. All rights reserved.
