import Foundation
import Network
import NetworkExtension
import Observation
import SwiftUI
import UIKit

extension VPNModel {
    var activeAccountSummary: String {
        if settings.accountMode == .personal {
            if let acct = personalAccount, acct.isRegistered {
                return acct.displaySummary
            }
            return "未登录 · 请先绑定专属账号"
        }
        return "自动免费 · 可切换专属账号提升稳定性"
    }

    func refreshPersonalAccount() {
        let activePersonal = personalAccounts.loadSafe(settings.tunnelProtocol)
            ?? personalAccounts.loadSafe(.awg)
            ?? personalAccounts.loadSafe(.wg)
        personalAccount = activePersonal
        var list = personalAccountLibrary.loadAllSafe()
        if let activePersonal, activePersonal.isRegistered,
           !list.contains(where: { $0.identityFingerprint == activePersonal.identityFingerprint || (!activePersonal.id.isEmpty && $0.id == activePersonal.id) }) {
            list = (try? personalAccountLibrary.upsert(activePersonal)) ?? [activePersonal] + list
        }
        savedPersonalAccounts = list
    }

    func setAccountMode(_ mode: UserSettings.AccountMode) throws {
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再切换节点账号。") }
        var value = settings
        value.accountMode = mode
        try applySettings(value)
        refreshPersonalAccount()
    }

    func persistPersonalAccount(_ account: WARPAccount) throws {
        try personalAccounts.save(account.cloned(for: .awg))
        try personalAccounts.save(account.cloned(for: .wg))
        savedPersonalAccounts = try personalAccountLibrary.upsert(account)
        personalAccount = account
        var next = settings
        next.accountMode = .personal
        if next != settings {
            try applySettings(next)
        } else {
            completedOptimizationStage = nil
            cache = nil; endpoints = []; results = [:]; trace = ""; errorMessage = nil
            startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization)
        }
    }

    func selectPersonalAccount(_ account: WARPAccount) throws {
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再切换节点账号。") }
        if personalAccount?.identityFingerprint == account.identityFingerprint && settings.accountMode == .personal {
            return
        }
        try personalAccounts.save(account.cloned(for: .awg))
        try personalAccounts.save(account.cloned(for: .wg))
        personalAccount = account
        var next = settings
        next.accountMode = .personal
        if next != settings {
            try applySettings(next)
        } else {
            completedOptimizationStage = nil
            cache = nil; endpoints = []; results = [:]; trace = ""; errorMessage = nil
            startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization)
        }
        let label = account.accountLabel.isEmpty ? account.origin.label : account.accountLabel
        message = "已切换至专属账号（\(label)）"
    }

    func loginZeroTrust(teamName: String, jwtToken: String) async throws {
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再登录专属账号。") }
        let account = try await WARPRegistration().registerZeroTrust(teamName: teamName, jwtToken: jwtToken, kind: settings.tunnelProtocol)
        try persistPersonalAccount(account)
        message = "Zero Trust 专属账号已绑定（\(account.accountLabel)）"
    }

    func loginWarpPlus(licenseKey: String) async throws {
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再绑定 WARP+ 密钥。") }
        let account = try await WARPRegistration().registerWarpPlus(licenseKey: licenseKey, kind: settings.tunnelProtocol)
        try persistPersonalAccount(account)
        message = "WARP+ 密钥已绑定（\(account.accountLabel)）"
    }

    func importPersonalAccount(privateKey: String, ipv4: String, ipv6: String, reservedText: String, peerPublicKey: String, label: String) throws {
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再导入凭证。") }
        let account = try WARPRegistration.importManualAccount(
            privateKey: privateKey, ipv4: ipv4, ipv6: ipv6,
            reservedText: reservedText, peerPublicKey: peerPublicKey,
            label: label, kind: settings.tunnelProtocol
        )
        try persistPersonalAccount(account)
        message = "专属凭证已导入（\(account.accountLabel)）"
    }

    func logoutPersonalAccount(revokeRemote: Bool) async throws {
        if let current = personalAccount {
            try await removePersonalAccount(current, revokeRemote: revokeRemote)
            return
        }
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再退出账号。") }
        try personalAccounts.deleteSlot()
        personalAccount = nil
        if settings.accountMode == .personal {
            var next = settings
            next.accountMode = .auto
            try applySettings(next)
        }
        message = "已退出专属账号，恢复自动获取模式"
    }

    func removePersonalAccount(_ account: WARPAccount, revokeRemote: Bool) async throws {
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再退出账号。") }
        var remoteRevokeFailed = false
        if revokeRemote && account.isRegistered && !account.token.isEmpty {
            do {
                try await WARPRegistration().revokeDevice(account)
            } catch {
                remoteRevokeFailed = true
                Diagnostics.record("revoke device failed: \(error.localizedDescription)", process: "app")
            }
        }
        let remaining = try personalAccountLibrary.remove(identityFingerprint: account.identityFingerprint)
        savedPersonalAccounts = remaining
        let removedActive = personalAccount?.identityFingerprint == account.identityFingerprint
        if removedActive {
            if let fallback = remaining.first {
                try personalAccounts.save(fallback.cloned(for: .awg))
                try personalAccounts.save(fallback.cloned(for: .wg))
                personalAccount = fallback
                if settings.accountMode == .personal {
                    completedOptimizationStage = nil
                    cache = nil; endpoints = []; results = [:]; trace = ""; errorMessage = nil
                    startPreparation(allowOptimization: foreground && settings.autoConnectAfterOptimization)
                }
                let label = fallback.accountLabel.isEmpty ? fallback.origin.label : fallback.accountLabel
                message = remoteRevokeFailed
                    ? "已移除原账号并切换至 \(label)（远端设备注销失败）"
                    : "已移除原账号并自动切换至 \(label)"
            } else {
                try personalAccounts.deleteSlot()
                personalAccount = nil
                if settings.accountMode == .personal {
                    var next = settings
                    next.accountMode = .auto
                    try applySettings(next)
                }
                if revokeRemote {
                    message = remoteRevokeFailed
                        ? "本地已移除，但因网络原因未能通知 Cloudflare 释放设备名额"
                        : "已退出登录并注销 Cloudflare 设备"
                } else {
                    message = "已退出专属账号，恢复自动获取模式"
                }
            }
        } else {
            let label = account.accountLabel.isEmpty ? account.origin.label : account.accountLabel
            message = remoteRevokeFailed
                ? "已移除本地账号（\(label)），但远端设备注销失败"
                : "已移除已保存账号（\(label)）"
        }
    }

    func syncPersonalAccountStatusIfNeeded(force: Bool = false) async {
        guard offlineSettingsRoot == nil,
              settings.accountMode == .personal,
              !syncingPersonalAccount,
              let account = personalAccount,
              account.isRegistered,
              !account.token.isEmpty,
              account.origin != .imported else { return }

        let syncKey = "personal-device-sync.\(account.identityFingerprint)"
        let now = Date().timeIntervalSince1970
        if !force {
            let last = AppGroupPreferences.shared.double(forKey: syncKey)
            if last > 0 && (now - last) < 86_400 { return }
        }

        syncingPersonalAccount = true
        defer { syncingPersonalAccount = false }

        do {
            let result = try await WARPRegistration().syncDeviceStatus(account)
            switch result {
            case .skipped:
                break
            case .active(let updated, let changed):
                AppGroupPreferences.shared.set(Date().timeIntervalSince1970, forKey: syncKey)
                if changed, personalAccount?.identityFingerprint == account.identityFingerprint {
                    try? personalAccounts.save(updated.cloned(for: .awg))
                    try? personalAccounts.save(updated.cloned(for: .wg))
                    if let list = try? personalAccountLibrary.upsert(updated) {
                        savedPersonalAccounts = list
                    }
                    personalAccount = updated
                    Diagnostics.record("personal account config synced from Cloudflare", process: "app")
                }
            case .revoked(let code):
                Diagnostics.record("personal account revoked on Cloudflare (HTTP \(code))", process: "app")
                errorMessage = "当前专属账号凭证已在 Cloudflare 服务端失效（HTTP \(code)），请前往「高级选项 → 节点账号」重新登录。"
                message = "专属账号已在服务端失效，请重新登录"
            }
        } catch {
            Diagnostics.record("personal account sync skipped: \(error.localizedDescription)", process: "app")
        }
    }
}
