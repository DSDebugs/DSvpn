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
        personalAccount = personalAccounts.loadSafe(.awg) ?? personalAccounts.loadSafe(.wg)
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
        personalAccount = account
        var next = settings
        next.accountMode = .personal
        if next != settings {
            try applySettings(next)
        } else {
            completedOptimizationStage = nil
            cache = nil; endpoints = []; results = [:]; trace = ""; errorMessage = nil
            startPreparation()
        }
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
        guard !active else { throw WARPError.message("请先断开 VPN 连接后再退出账号。") }
        if revokeRemote, let existing = personalAccount, existing.isRegistered {
            try? await WARPRegistration().revokeDevice(existing)
        }
        try personalAccounts.deleteSlot()
        personalAccount = nil
        if settings.accountMode == .personal {
            var next = settings
            next.accountMode = .auto
            try applySettings(next)
        }
        message = revokeRemote ? "已退出登录并注销 Cloudflare 设备" : "已退出专属账号，恢复自动获取模式"
    }
}
