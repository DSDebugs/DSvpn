import AuthenticationServices
import SwiftUI

// MARK: - Node Account Sub-Page (Auto vs Personal: Zero Trust / WARP+ / Manual Import)

struct NodeAccountView: View {
    var model: VPNModel

    private enum LoginTab: String, CaseIterable, Identifiable {
        case email, warpPlus
        var id: String { rawValue }
        var label: LocalizedText {
            switch self {
            case .email: return "邮箱登录"
            case .warpPlus: return "WARP+ 密钥"
            }
        }
    }

    @State private var loginTab: LoginTab = .email
    @State private var teamName = ""
    @State private var pastedToken = ""
    @State private var showTokenFallback = false
    @State private var licenseKey = ""
    @State private var busy = false
    @State private var statusAlert: String?
    @State private var showLogoutConfirm = false
    @State private var accountPendingLogout: WARPAccount?
    @State private var showManualImport = false
    @State private var authHelper = CloudflareAccessAuth()
    @Environment(\.colorScheme) private var colorScheme

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var cardBackground: Color {
        colorScheme == .dark ? Color(red: 0.095, green: 0.102, blue: 0.125) : Color(.secondarySystemGroupedBackground)
    }

    private var cardBorder: Color {
        colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)
    }

    private var inputBackground: Color {
        colorScheme == .dark ? Color.black.opacity(0.28) : Color(.tertiarySystemGroupedBackground)
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                // Card 1: 获取方式 (自动获取 | 我的账号)
                VStack(alignment: .leading, spacing: 8) {
                    sectionHeader("获取方式")
                    VStack(alignment: .leading, spacing: 11) {
                        HStack(spacing: 4) {
                            ForEach(UserSettings.AccountMode.allCases) { mode in
                                let selected = model.settings.accountMode == mode
                                Button {
                                    guard model.settings.accountMode != mode else { return }
                                    UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                    withAnimation(.spring(response: 0.28, dampingFraction: 0.86)) {
                                        do {
                                            try model.setAccountMode(mode)
                                        } catch {
                                            statusAlert = error.localizedDescription
                                        }
                                    }
                                } label: {
                                    Text(t(LocalizedText(mode.label)))
                                        .font(.subheadline.weight(selected ? .semibold : .regular))
                                        .foregroundStyle(selected ? Color.white : Color(.secondaryLabel))
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 8)
                                        .background(
                                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                                .fill(selected ? DSTheme.sapphire : Color.clear)
                                        )
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .disabled(busy)
                                .accessibilityIdentifier("accountMode_\(mode.rawValue)")
                            }
                        }
                        .padding(3)
                        .background(
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .fill(Color(.tertiarySystemFill))
                        )

                        Text(t(model.settings.accountMode == .personal
                               ? "开启后不再临时注册，全程使用专属账号获取节点"
                               : "默认使用自动免费方式获取节点，开箱即用"))
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))

                        if model.active {
                            Label(t("VPN 已连接，切换或更换账号前请先断开连接"), systemImage: "exclamationmark.triangle.fill")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                    }
                    .padding(16)
                    .background(cardSurface)
                }

                if model.settings.accountMode == .personal {
                // Saved Personal Accounts List (supports multiple coexisting accounts & switching)
                if !model.savedPersonalAccounts.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        sectionHeader("已保存的个人账号")
                        VStack(spacing: 0) {
                            ForEach(Array(model.savedPersonalAccounts.enumerated()), id: \.element.fingerprint) { idx, acct in
                                let isCurrent = model.personalAccount?.fingerprint == acct.fingerprint
                                HStack(spacing: 12) {
                                    Button {
                                        guard !isCurrent else { return }
                                        UIImpactFeedbackGenerator(style: .light).impactOccurred()
                                        withAnimation(.spring(response: 0.25, dampingFraction: 0.86)) {
                                            do {
                                                try model.selectPersonalAccount(acct)
                                            } catch {
                                                statusAlert = error.localizedDescription
                                            }
                                        }
                                    } label: {
                                        HStack(spacing: 12) {
                                            Image(systemName: isCurrent ? "checkmark.circle.fill" : "circle")
                                                .font(.title3)
                                                .foregroundStyle(isCurrent ? .green : Color(.tertiaryLabel))
                                            VStack(alignment: .leading, spacing: 3) {
                                                HStack(spacing: 6) {
                                                    Text(acct.accountLabel.isEmpty ? t("已绑定专属账号") : acct.accountLabel)
                                                        .font(.body.weight(.semibold))
                                                        .foregroundStyle(Color(.label))
                                                        .lineLimit(1)
                                                    if isCurrent {
                                                        Text(t("使用中"))
                                                            .font(.caption2.weight(.semibold))
                                                            .foregroundStyle(.green)
                                                            .padding(.horizontal, 7)
                                                            .padding(.vertical, 2)
                                                            .background(Capsule().fill(Color.green.opacity(0.14)))
                                                    }
                                                }
                                                Text(t(LocalizedText(acct.origin.label)) + " · " + acct.ipv4)
                                                    .font(.caption)
                                                    .foregroundStyle(Color(.secondaryLabel))
                                            }
                                            Spacer(minLength: 4)
                                        }
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .disabled(busy || model.active)

                                    Button(t("退出登录")) {
                                        accountPendingLogout = acct
                                        showLogoutConfirm = true
                                    }
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.red)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 6)
                                    .background(Capsule().fill(Color.red.opacity(0.14)))
                                    .disabled(busy || model.active)
                                }
                                .padding(16)
                                if idx < model.savedPersonalAccounts.count - 1 {
                                    Divider().padding(.leading, 48)
                                }
                            }
                        }
                        .background(cardSurface)
                    }
                }

                // Card 2: 登录专属账号
                VStack(alignment: .leading, spacing: 8) {
                    sectionHeader("登录专属账号")
                    VStack(alignment: .leading, spacing: 14) {
                        HStack(spacing: 4) {
                            ForEach(LoginTab.allCases) { tab in
                                let selected = loginTab == tab
                                Button {
                                    withAnimation(.easeInOut(duration: 0.18)) { loginTab = tab }
                                } label: {
                                    Text(t(tab.label))
                                        .font(.subheadline.weight(selected ? .semibold : .regular))
                                        .foregroundStyle(selected ? Color.white : Color(.secondaryLabel))
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 8)
                                        .background(
                                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                                .fill(selected ? DSTheme.sapphire : Color.clear)
                                        )
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(3)
                        .background(
                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                .fill(Color(.tertiarySystemFill))
                        )

                        if loginTab == .email {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(t("团队名称"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.label))

                                HStack(spacing: 6) {
                                    TextField("my-team", text: $teamName)
                                        .font(.subheadline)
                                        .autocorrectionDisabled()
                                        .textInputAutocapitalization(.never)
                                        .environment(\.layoutDirection, .leftToRight)
                                        .accessibilityIdentifier("zeroTrustTeamField")
                                    Text(".cloudflareaccess.com")
                                        .font(.caption)
                                        .foregroundStyle(Color(.tertiaryLabel))
                                        .lineLimit(1)
                                }
                                .padding(.horizontal, 12)
                                .padding(.vertical, 11)
                                .background(
                                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                                        .fill(inputBackground)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 11, style: .continuous)
                                                .strokeBorder(cardBorder, lineWidth: 0.8)
                                        )
                                )
                            }

                            Button {
                                Task { await startZeroTrustLogin() }
                            } label: {
                                HStack(spacing: 8) {
                                    if busy { ProgressView().tint(.white).controlSize(.small) }
                                    Text(t("前往 Cloudflare 邮箱登录"))
                                        .font(.subheadline.weight(.semibold))
                                }
                                .foregroundStyle(.white)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(LinearGradient(
                                            colors: [Color(red: 0.14, green: 0.56, blue: 1.0), DSTheme.sapphire],
                                            startPoint: .top, endPoint: .bottom
                                        ))
                                        .shadow(color: DSTheme.sapphire.opacity(0.32), radius: 8, y: 3)
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(busy || model.active)
                            .opacity(busy || model.active ? 0.6 : 1)
                            .accessibilityIdentifier("zeroTrustLoginButton")

                            Text(t("通过官方安全网页收验证码登录，App 不接触密码"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))

                            DisclosureGroup(t("网页未自动跳回？粘贴令牌完成绑定"), isExpanded: $showTokenFallback) {
                                VStack(spacing: 10) {
                                    TextField(t("粘贴回调链接或 eyJ... 令牌"), text: $pastedToken, axis: .vertical)
                                        .font(.system(.caption, design: .monospaced))
                                        .lineLimit(2...4)
                                        .autocorrectionDisabled()
                                        .textInputAutocapitalization(.never)
                                        .padding(10)
                                        .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(inputBackground))
                                    Button(t("验证并绑定")) {
                                        Task { await bindPastedZeroTrustToken() }
                                    }
                                    .font(.subheadline.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 10)
                                    .background(RoundedRectangle(cornerRadius: 10, style: .continuous).fill(DSTheme.sapphire.opacity(0.18)))
                                    .foregroundStyle(DSTheme.sapphire)
                                    .disabled(busy || model.active)
                                }
                                .padding(.top, 8)
                            }
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                        } else {
                            VStack(alignment: .leading, spacing: 8) {
                                Text(t("WARP+ 密钥"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.label))

                                TextField("XXXXXXXX-XXXXXXXX-XXXXXXXX", text: $licenseKey)
                                    .font(.system(.subheadline, design: .monospaced))
                                    .autocorrectionDisabled()
                                    .textInputAutocapitalization(.never)
                                    .environment(\.layoutDirection, .leftToRight)
                                    .padding(.horizontal, 12)
                                    .padding(.vertical, 11)
                                    .background(
                                        RoundedRectangle(cornerRadius: 11, style: .continuous)
                                            .fill(inputBackground)
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                                    .strokeBorder(cardBorder, lineWidth: 0.8)
                                            )
                                    )
                                    .accessibilityIdentifier("warpPlusLicenseField")
                            }

                            Button {
                                Task { await bindWarpPlusLicense() }
                            } label: {
                                HStack(spacing: 8) {
                                    if busy { ProgressView().tint(.white).controlSize(.small) }
                                    Text(t("绑定 WARP+ 密钥"))
                                        .font(.subheadline.weight(.semibold))
                                }
                                .foregroundStyle(.white)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 13)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(LinearGradient(
                                            colors: [Color(red: 0.14, green: 0.56, blue: 1.0), DSTheme.sapphire],
                                            startPoint: .top, endPoint: .bottom
                                        ))
                                        .shadow(color: DSTheme.sapphire.opacity(0.32), radius: 8, y: 3)
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(busy || model.active)
                            .opacity(busy || model.active ? 0.6 : 1)
                            .accessibilityIdentifier("warpPlusBindButton")

                            Text(t("支持官方 1.1.1.1 客户端 26 位密钥，绑定后升级高速路由"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                        }

                        HStack {
                            Spacer()
                            Button {
                                showManualImport = true
                            } label: {
                                HStack(spacing: 3) {
                                    Text(t("已有凭证？手动导入"))
                                    Image(systemName: "chevron.right")
                                        .font(.caption2.weight(.semibold))
                                }
                                .font(.caption.weight(.medium))
                                .foregroundStyle(DSTheme.sapphire)
                            }
                            .buttonStyle(.plain)
                            .disabled(busy || model.active)
                            Spacer()
                        }
                        .padding(.top, 2)
                    }
                    .padding(16)
                    .background(cardSurface)
                }
                }
            }
                .animation(.spring(response: 0.28, dampingFraction: 0.86), value: model.settings.accountMode)
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("节点账号"))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            model.refreshPersonalAccount()
            if teamName.isEmpty, let savedTeam = model.personalAccount?.teamName { teamName = savedTeam }
        }
        .sheet(isPresented: $showManualImport) {
            ManualCredentialSheet(model: model)
        }
        .confirmationDialog(t("退出专属账号"), isPresented: $showLogoutConfirm, titleVisibility: .visible) {
            Button(t("仅本机退出"), role: .destructive) {
                let target = accountPendingLogout
                accountPendingLogout = nil
                Task { await performLogout(target, revokeRemote: false) }
            }
            if let acct = accountPendingLogout ?? model.personalAccount, acct.origin != .imported, !acct.token.isEmpty {
                Button(t("退出并注销 Cloudflare 后台设备"), role: .destructive) {
                    let target = accountPendingLogout
                    accountPendingLogout = nil
                    Task { await performLogout(target, revokeRemote: true) }
                }
            }
            Button(t("取消"), role: .cancel) {
                accountPendingLogout = nil
            }
        } message: {
            if let target = accountPendingLogout,
               model.savedPersonalAccounts.count > 1 {
                if model.personalAccount?.fingerprint == target.fingerprint {
                    Text(t("移除当前账号后将自动切换到其他已保存账号。"))
                } else {
                    Text(t("将从本机已保存账号列表中移除该账号。"))
                }
            } else {
                Text(t("退出后将自动切回「自动获取」模式。"))
            }
        }
        .alert(t("账号提示"), isPresented: Binding(get: { statusAlert != nil }, set: { if !$0 { statusAlert = nil } })) {
            Button(t("好")) { statusAlert = nil }
        } message: {
            Text(statusAlert ?? "")
        }
    }

    private func sectionHeader(_ title: LocalizedText) -> some View {
        Text(t(title))
            .font(.caption.weight(.medium))
            .foregroundStyle(Color(.secondaryLabel))
            .padding(.leading, 14)
    }

    private var cardSurface: some View {
        SettingsBentoCardSurface()
    }

    private func startZeroTrustLogin() async {
        busy = true
        defer { busy = false }
        do {
            let (team, jwt) = try await authHelper.authenticate(teamName: teamName)
            try await model.loginZeroTrust(teamName: team, jwtToken: jwt)
            statusAlert = t("登录成功，已切换为您的 Zero Trust 专属账号。")
        } catch {
            statusAlert = error.localizedDescription
        }
    }

    private func bindPastedZeroTrustToken() async {
        let team = CloudflareAccessAuth.normalizedTeamName(teamName)
        guard CloudflareAccessAuth.isValidTeamName(team) else {
            statusAlert = t("请先填写有效的团队名称。")
            return
        }
        guard let jwt = CloudflareAccessAuth.extractJWT(from: pastedToken) else {
            statusAlert = t("未识别到有效的登录令牌，请粘贴完整的回调链接或 eyJ... 令牌。")
            return
        }
        busy = true
        defer { busy = false }
        do {
            try await model.loginZeroTrust(teamName: team, jwtToken: jwt)
            pastedToken = ""
            showTokenFallback = false
            statusAlert = t("绑定成功，已切换为您的 Zero Trust 专属账号。")
        } catch {
            statusAlert = error.localizedDescription
        }
    }

    private func bindWarpPlusLicense() async {
        busy = true
        defer { busy = false }
        do {
            try await model.loginWarpPlus(licenseKey: licenseKey)
            licenseKey = ""
            statusAlert = t("WARP+ 密钥绑定成功，已切换为您的专属账号。")
        } catch {
            statusAlert = error.localizedDescription
        }
    }

    private func performLogout(_ target: WARPAccount?, revokeRemote: Bool) async {
        busy = true
        defer { busy = false }
        do {
            if let target {
                try await model.removePersonalAccount(target, revokeRemote: revokeRemote)
            } else {
                try await model.logoutPersonalAccount(revokeRemote: revokeRemote)
            }
        } catch {
            statusAlert = error.localizedDescription
        }
    }
}

// MARK: - Manual Credential Import Sheet

private struct ManualCredentialSheet: View {
    var model: VPNModel
    @Environment(\.dismiss) private var dismiss
    @State private var label = ""
    @State private var privateKey = ""
    @State private var ipv4 = "172.16.0.2"
    @State private var ipv6 = ""
    @State private var reserved = ""
    @State private var peerPublicKey = ""
    @State private var errorText: String?

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        NavigationStack {
            Form {
                Section(t("必填凭证")) {
                    TextField(t("备注名称（如 我的 Zero Trust）"), text: $label)
                    TextField(t("WireGuard 私钥（Base64）"), text: $privateKey)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }
                Section(t("可选参数（留空使用默认）")) {
                    TextField("IPv4 (172.16.0.2)", text: $ipv4)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField(t("IPv6（留空默认）"), text: $ipv6)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField(t("Reserved / Client ID（如 12,34,56）"), text: $reserved)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField(t("对端公钥（留空默认 Cloudflare 公钥）"), text: $peerPublicKey)
                        .font(.system(.caption, design: .monospaced))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                }
                if let errorText {
                    Section {
                        Text(errorText).font(.caption).foregroundStyle(.red)
                    }
                }
            }
            .scrollIndicators(.hidden)
            .navigationTitle(t("手动导入凭证"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(t("取消")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(t("导入并启用")) {
                        do {
                            try model.importPersonalAccount(
                                privateKey: privateKey, ipv4: ipv4, ipv6: ipv6,
                                reservedText: reserved, peerPublicKey: peerPublicKey, label: label
                            )
                            dismiss()
                        } catch {
                            errorText = error.localizedDescription
                        }
                    }
                }
            }
        }
    }
}

// MARK: - Resolver Settings Sub-Page (Presets + Custom DoH/IP)

struct ResolverSettingsView: View {
    var model: VPNModel

    private struct Preset: Identifiable {
        let id: String
        let title: LocalizedText
        let subtitle: LocalizedText
        let icon: String
        let tint: Color
        let value: String
    }

    private static let presets: [Preset] = [
        Preset(id: "quad9", title: "自动推荐 · Quad9 无日志", subtitle: "瑞士无日志加密解析，默认推荐", icon: "shield.fill", tint: DSTheme.sapphire, value: ""),
        Preset(id: "adguard", title: "AdGuard 去广告加密", subtitle: "https://dns.adguard-dns.com/dns-query", icon: "checkmark.shield.fill", tint: DSTheme.emerald, value: "https://dns.adguard-dns.com/dns-query"),
        Preset(id: "google", title: "Google 加密解析", subtitle: "https://dns.google/dns-query", icon: "network", tint: .teal, value: "https://dns.google/dns-query")
    ]

    @State private var customInput: String
    @State private var errorMessage: String?
    @State private var savedFeedback = false
    @Environment(\.colorScheme) private var colorScheme
    private var isDark: Bool { colorScheme == .dark }

    init(model: VPNModel) {
        self.model = model
        _customInput = State(initialValue: model.settings.customDNS)
    }

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    SettingsBentoSection(title: t("常用无日志加密服务")) {
                        ForEach(Array(Self.presets.enumerated()), id: \.element.id) { index, preset in
                            let isSelected = model.settings.customDNS.trimmingCharacters(in: .whitespacesAndNewlines) == preset.value
                            Button {
                                customInput = preset.value
                                save(preset.value)
                            } label: {
                                HStack(spacing: 12) {
                                    SettingsGlassBadge(systemName: preset.icon, tint: preset.tint)
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(t(preset.title))
                                            .font(.body.weight(.medium))
                                            .foregroundStyle(Color(.label))
                                        Text(t(preset.subtitle))
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                            .lineLimit(1)
                                    }
                                    Spacer(minLength: 10)
                                    SettingsCheckCircle(selected: isSelected)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                                .background(isSelected ? DSTheme.sapphire.opacity(isDark ? 0.12 : 0.06) : Color.clear)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if index < Self.presets.count - 1 {
                                SettingsHairlineDivider()
                            }
                        }
                    }

                    SettingsBentoSection(
                        title: t("自定义地址（支持 https:// 加密地址或 IP）"),
                        footer: t("每行填写一个，最多 8 个；规则分流与全局模式都会生效。")
                    ) {
                        VStack(alignment: .leading, spacing: 12) {
                            TextField(t("留空自动使用无日志加密服务"), text: $customInput, axis: .vertical)
                                .font(.system(.caption, design: .monospaced))
                                .lineLimit(2...4)
                                .autocorrectionDisabled()
                                .textInputAutocapitalization(.never)
                                .environment(\.layoutDirection, .leftToRight)
                                .padding(12)
                                .background(
                                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                                        .fill(isDark ? Color.black.opacity(0.28) : Color(.tertiarySystemGroupedBackground))
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                                .strokeBorder(isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06), lineWidth: 0.8)
                                        )
                                )
                                .accessibilityIdentifier("customDNSField")

                            if let errorMessage {
                                Text(errorMessage)
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            } else if savedFeedback {
                                Label(t(model.active ? "已保存，将在隧道内自动同步" : "解析地址已保存"), systemImage: "checkmark.circle.fill")
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(DSTheme.emerald)
                            }

                            Button {
                                save(customInput)
                            } label: {
                                Text(t("保存自定义解析地址"))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.white)
                                    .frame(maxWidth: .infinity)
                                    .padding(.vertical, 12)
                                    .background(
                                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                                            .fill(
                                                LinearGradient(
                                                    colors: [Color(red: 0.14, green: 0.56, blue: 1.0), DSTheme.sapphire],
                                                    startPoint: .top,
                                                    endPoint: .bottom
                                                )
                                            )
                                            .shadow(color: DSTheme.sapphire.opacity(0.28), radius: 8, y: 3)
                                    )
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(16)
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle(t("解析服务器"))
        .navigationBarTitleDisplayMode(.inline)
        .preferredColorScheme(model.settings.theme.colorScheme)
    }

    private func save(_ raw: String) {
        var next = model.settings
        next.customDNS = raw
        do {
            _ = try next.dnsServers()
            try model.applySettings(next)
            errorMessage = nil
            savedFeedback = true
        } catch {
            savedFeedback = false
            errorMessage = error.localizedDescription
        }
    }
}
