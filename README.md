# DSVPN (iOS 26+)

基于 Cloudflare WARP 与 Mihomo（Clash.Meta）内核的极简高速 iOS VPN 客户端（仅支持 iOS 26.0+），支持自动推荐协议（AmneziaWG / MASQUE / WireGuard）、首节点秒连、On-Demand 断线自动重连与前台断流无感热切换。

## 构建说明

### 1. 本地构建
```bash
bash Scripts/bootstrap.sh
open DSVPN.xcodeproj
```

### 2. GitHub Actions 无签名 IPA 打包
推送到 `main` 分支或手动触发 `.github/workflows/ios-ipa-build.yml` 即可在 `macos-26` 上自动构建并输出 `DSVPN-unsigned.ipa`。

### 3. 自签安装权限说明（重要）
无签名 IPA 不包含签名与权限描述，自签时请使用 **TrollStore（巨魔）**、**付费个人开发者证书** 或 **企业证书**（免费 Apple ID 无 Network Extension 权限），并确保保留/注入以下三项权限：
- `com.apple.developer.networking.networkextension`: `["packet-tunnel-provider"]`
- `com.apple.security.application-groups`: `["group.com.DSVPN.app"]`
- `keychain-access-groups`: `["$(AppIdentifierPrefix)com.DSVPN.app.shared"]`
