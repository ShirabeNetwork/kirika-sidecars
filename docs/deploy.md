# 签名主机部署与运维

签名主机：Debian 12（netcup），已有 `python3`（3.11）、`gpg`、`curl`、`openssl`（3.0）；不需要 `jq`。以下命令以 root 执行，签名本身只以非 root、nologin 的 `kirika-sign` 运行。

## 1. 现状（2026-11-21）

| 东西 | 路径 | 来源 / 说明 |
|---|---|---|
| 账户 | `kirika-sign`（uid 1000，shell `/usr/sbin/nologin`，home `/home/kirika-sign`） | 已有 |
| 机密目录 | `/home/kirika-sign/secrets/`（0700，属 `kirika-sign`） | 已有：`devid.key`（Developer ID 私钥，在本机生成、永不离开）、`devid.csr`、`devid.cer`（Developer ID Application，Team 745ZV5NNK8，到期 2027-12-21）、`AuthKey_<key-id>.p8`（App Store Connect API key）、`github-token`（细粒度，只限本仓库：Actions 读、Contents 读写，约 2027-11 到期） |
| 清单签名私钥 | `/home/kirika-sign/secrets/manifest-ed25519.key`（0600）与公钥 `manifest-ed25519.pub.pem`（0644） | 2026-11-21 在本机以 `kirika-sign` 生成：`runuser -u kirika-sign -- sh -c 'umask 077; openssl genpkey -algorithm ed25519 -out …/manifest-ed25519.key; openssl pkey -in …/manifest-ed25519.key -pubout -out …/manifest-ed25519.pub.pem'`（输出不打印）；公钥 hex `babbd6195054e6b7e0a57918061bcab9b56369479917c5d8eb50061f54374c40`，Kirika 内置。私钥从不离开本机 |
| 公证 key JSON | `/home/kirika-sign/secrets/notary-api-key.json`（0600） | 2026-11-21 新建：`rcodesign encode-app-store-connect-api-key -o … <issuer-id> <key-id> …/AuthKey_<key-id>.p8`（以 `kirika-sign`、umask 077 运行，输出不打印；issuer id / key id 记在签名主机运维者的私有文档里） |
| rcodesign | `/usr/local/bin/rcodesign`（0755 root）；许可证 `/usr/local/share/doc/apple-codesign-0.29.0/COPYING` | apple-codesign 0.29.0 官方 release `apple-codesign-0.29.0-x86_64-unknown-linux-musl.tar.gz`，SHA-256 `dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002`（与 release 的 `.sha256` 和 `SHA256SUMS` 一致）；安装后的二进制 SHA-256 `dab9a7465f96aba3c81e793775510f745b91a46b6418e89f7317b5d8fc7bcea2` |
| 签名端脚本 | `/usr/local/lib/kirika-sidecars-signer/{signer.py,tor_bundle.py}`（root 所有，0755 / 0644） | 本仓库 `signer/` |
| systemd | `/etc/systemd/system/kirika-sidecars-signer.{service,timer}` | 本仓库 `signer/systemd/`；unit 里已写 `KIRIKA_MANIFEST_KEY` / `KIRIKA_MANIFEST_PUBKEY`；timer 在端到端验证后 enable（2026-11-21） |
| 工作目录 | `/var/lib/kirika-sidecars-signer/`（`StateDirectory`，0700，属 `kirika-sign`） | `state.json`、`drafts/<tag>/`（资产、清单、`build.json`、`release-notes.md`、`tools.log`、`notary-log.json`）、`logs/`（失败构建的工具日志） |
| 到期提醒（已有，不属于本流水线、不要改） | `/usr/local/lib/kirika-sign/expiry-check.py`、`kirika-sign-expiry.{service,timer}` | 每天 09:00（柏林时间）以 root 检查 `devid.cer` 与 GitHub token 的到期（60/30/14/7/3/1/0 天）并在 token 返回 401/403 时立即提醒，经 `/root/.local/bin/ops-alert` 发信（键 `kirika-sign:token:invalid` 等） |

`ops-alert`（`/root/.local/bin/ops-alert`，0700 root，在 0700 的 `/root` 下）**`kirika-sign` 无法调用**。所以签名端不自己发信：服务失败（包括 GitHub 返回 401/403 时的退出码 3）时，unit 的 `OnFailure=kirika-sign-expiry.service` 以 root 立即跑一遍已有的到期 / token 检查，由它经 ops-alert 发 `kirika-sign:token:invalid`（token 正常时它会 `resolve` 这个键）。其他失败（验签、公证）不发信，看 `systemctl --failed` 与日志。

## 2. 安装 / 更新

```sh
# rcodesign（核对 SHA-256 后安装）
U=https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign/0.29.0
T=apple-codesign-0.29.0-x86_64-unknown-linux-musl
cd "$(mktemp -d)" && curl -sSfLO $U/$T.tar.gz -O $U/SHA256SUMS
grep " $T.tar.gz\$" SHA256SUMS | sha256sum -c -
tar xzf $T.tar.gz
install -o root -g root -m 0755 $T/rcodesign /usr/local/bin/rcodesign
install -d /usr/local/share/doc/apple-codesign-0.29.0 && install -m 0644 $T/COPYING /usr/local/share/doc/apple-codesign-0.29.0/

# 公证 key JSON（只传路径，不打印）
runuser -u kirika-sign -- sh -c 'umask 077; HOME=/home/kirika-sign rcodesign encode-app-store-connect-api-key \
  -o /home/kirika-sign/secrets/notary-api-key.json <issuer-id> <key-id> \
  /home/kirika-sign/secrets/AuthKey_<key-id>.p8 >/dev/null 2>&1'

# 签名端（从本仓库的检出；更新时同样执行）
install -d -o root -g root -m 0755 /usr/local/lib/kirika-sidecars-signer
install -o root -g root -m 0755 signer/signer.py /usr/local/lib/kirika-sidecars-signer/
install -o root -g root -m 0644 signer/tor_bundle.py /usr/local/lib/kirika-sidecars-signer/
install -o root -g root -m 0644 signer/systemd/kirika-sidecars-signer.{service,timer} /etc/systemd/system/
systemctl daemon-reload
```

签名主机不需要 Kirika 私有仓库的访问权，只读本公开仓库。

### 首次切换到 Linux 双清单

1. 在维护窗口暂停 `kirika-sidecars-signer.timer`，等正在运行的 service 结束。确认 `status` 中没有要保留的未发布草稿。新构建会替换旧草稿。保留 `state.json` 和原有密钥，保证发布序号递增。
2. 等同一版本的工作流和提取脚本进入 `main`，按上节成对更新签名主机上的 `signer.py` 与 `tor_bundle.py`。无需安装 Linux 运行库、执行下载的 ELF、修改 unit 或更换 Ed25519 密钥。旧三平台产物和缺少 `manifest-v2` 的草稿必须重建。
3. 从 `main` 手动触发一次 `extract-tor`，选择完整且不低于上次发布的版本。定时任务的 `--skip-if-done` 会跳过已有 release 或未过期产物的版本。手动触发可以为同一上游版本生成新产物。确认新的 `tor-pending-<版本>` 来自成功的运行，含五条 `bundle` 和 28 条 `file`。
4. 确认可以正式发布后再按第 3 节启动服务并恢复定时器。发布后，旧客户端的 `manifest` 仍只有 macOS 两种架构和 Windows x86_64。`manifest-v2` 在相同格式、序号及上游版本下追加 `linux-x86_64`、`linux-aarch64`，每种架构提供带平台前缀的 `tor`、`libevent-2.1.so.7`、`libcrypto.so.3`、`libssl.so.3` 和 `lyrebird`，共用 `geoip`、`geoip6`。两个清单和 `bridges-manifest` 各有独立的 `.sig`。

可在独立 Linux 机器上按 [README 的命令](../README.zh-CN.md#清单签名公钥) 用公钥验证三份清单及两个 Linux 包，再按 [发布流程](pipeline.md#6-发布) 比对下载资产。若只检查已构建草稿，用下面的命令，当前目录须为该草稿目录，公钥文件须为配置的 Ed25519 密钥对应的公钥。该检查不访问 GitHub。

```sh
set -e
for m in manifest manifest-v2 bridges/manifest; do
  runuser -u kirika-sign -- openssl pkeyutl -verify -pubin -rawin \
    -inkey /home/kirika-sign/secrets/manifest-ed25519.pub.pem -in "$m" -sigfile "$m.sig"
done
grep -E '^(version|upstream|platform) ' manifest manifest-v2
```

## 3. 启用

前提：本仓库已推送（`extract-tor` 工作流存在于 `main`）、清单签名私钥已就位（§1；unit 已带 `KIRIKA_MANIFEST_KEY` 与 `KIRIKA_MANIFEST_PUBKEY`，签名端也会自动使用 `secrets/manifest-ed25519.key`）。

```sh
systemctl daemon-reload
systemctl start kirika-sidecars-signer.service        # 先手动跑一次：取最新产物 → 草稿 → 签清单 → 发布
journalctl -u kirika-sidecars-signer.service -n 100   # 核对 "published tor-…"
systemctl enable --now kirika-sidecars-signer.timer   # 每天 07:00（柏林时间）+ 至多 30 分钟随机延迟
```

换钥（私钥泄露或轮换）：在本机生成新私钥（§1 的命令，换文件名），把新公钥加进 Kirika 内置的信任公钥并发布新版 Kirika，再改 unit 的两个变量。旧公钥从 Kirika 移除之前，旧私钥签的清单仍被接受。

离线签名时不设 `KIRIKA_MANIFEST_KEY`，移走默认私钥文件，只设 `KIRIKA_MANIFEST_PUBKEY`。以 `kirika-sign` 身份运行 `signer.py --workdir /var/lib/kirika-sidecars-signer publish --signature manifest.sig --signature-v2 manifest-v2.sig --bridges-signature bridges-manifest.sig`。三份签名必须来自同一密钥，各为 64 个原始字节。加 `--sign-only` 可只写入并验证签名。定时器的下一次运行仍可发布已签名且已公证的草稿。

## 4. 日常操作

```sh
systemctl start kirika-sidecars-signer.service             # 立即跑一次（取最新产物 → 草稿 → 有私钥则发布）
journalctl -u kirika-sidecars-signer.service -n 100
runuser -u kirika-sign -- python3 -I /usr/local/lib/kirika-sidecars-signer/signer.py \
  --workdir /var/lib/kirika-sidecars-signer status        # 状态与待发布草稿
```

在服务沙箱里手动构建 / 发布（与 unit 完全相同的加固参数）：用 `systemd-run --wait --pipe -p User=kirika-sign …` 把 unit `[Service]` 段的各项作为 `-p` 传入，再执行 `signer.py build --version <版本>`（`--no-notarize` 只用于测试，结果不可发布）或 `signer.py publish`。

## 5. 续期

- **Developer ID 证书**（到期 2027-12-21；提醒由 `kirika-sign-expiry` 发）：在签名主机上以 `kirika-sign` 生成新私钥与 CSR（`openssl req -new -newkey rsa:2048 -nodes -keyout devid.key.new -out devid.csr.new -subj …`，umask 077，放在 `secrets/`），在 developer.apple.com → Certificates → Developer ID Application 上传 CSR 签发，下载 `.cer` 存为 `devid.cer.new`，核对公钥与新私钥匹配（`openssl x509 -inform DER -in devid.cer.new -noout -pubkey | sha256sum` 与 `openssl pkey -in devid.key.new -pubout | sha256sum` 相同），再替换 `devid.key` / `devid.cer`（旧的先改名留存到确认新证书可用）。之后重新构建并发布（新清单版本），旧证书签的二进制在其到期后仍有效（带安全时间戳）。
- **GitHub token**（约 2027-11 到期）：GitHub → Settings → Developer settings → Fine-grained tokens → 重新生成（只限 `ShirabeNetwork/kirika-sidecars`：Actions 只读、Contents 读写），写入 `/home/kirika-sign/secrets/github-token`（0600，属 `kirika-sign`），不要打印。
- **App Store Connect API key** 撤销 / 更换后重新生成 `notary-api-key.json`（第 2 节命令）。

## 6. 撤销

签名端（本流水线）：

```sh
systemctl disable --now kirika-sidecars-signer.timer
rm /etc/systemd/system/kirika-sidecars-signer.service /etc/systemd/system/kirika-sidecars-signer.timer
systemctl daemon-reload
rm -r /usr/local/lib/kirika-sidecars-signer
rm -r /var/lib/kirika-sidecars-signer            # 草稿与状态；先确认不再需要
rm /home/kirika-sign/secrets/notary-api-key.json
rm /usr/local/bin/rcodesign && rm -r /usr/local/share/doc/apple-codesign-0.29.0
```

到期提醒（已有组件，按需）：`systemctl disable --now kirika-sign-expiry.timer`，再删 `/etc/systemd/system/kirika-sign-expiry.{service,timer}`、`systemctl daemon-reload`，删 `/usr/local/lib/kirika-sign`。

凭据本身：在 Apple 开发者网站吊销 Developer ID 证书（会让已签的二进制在新检查中失效，只在泄露时这样做）、在 App Store Connect 撤销 API key、在 GitHub 删除 token；最后删除 `/home/kirika-sign/secrets` 与账户。

---

Copyright (c) 2026 ShirabeNetwork. All rights reserved.
