import SwiftUI

// MARK: - Double-Hop Exit Proxy Settings Sub-Page

struct ExitProxySettingsView: View {
    var model: VPNModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    @State private var enabled: Bool = false
    @State private var host: String = ""
    @State private var portText: String = "1080"
    @State private var username: String = ""
    @State private var password: String = ""
    @State private var blockQuicUDP: Bool = true
    @State private var errorMessage: String?
    @State private var testing: Bool = false
    @State private var testStatus: (ok: Bool, text: String)?

    private func t(_ text: LocalizedText) -> String { text.localized(in: model.settings.language) }

    private var cardBackground: Color {
        colorScheme == .dark ? Color(red: 0.095, green: 0.102, blue: 0.125) : Color(.secondarySystemGroupedBackground)
    }

    private var cardBorder: Color {
        colorScheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(spacing: 0) {
                    Toggle(isOn: $enabled) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(t("启用双跳出口 (SOCKS5)"))
                                .font(.body.weight(.medium))
                            Text(t("WARP 作为前置入口，代理 TCP 流量经隧道转发至自建落地服务器"))
                                .font(.caption)
                                .foregroundStyle(Color(.secondaryLabel))
                        }
                    }
                    .tint(DSTheme.sapphire)
                    .padding(16)
                }
                .background(
                    RoundedRectangle(cornerRadius: 18, style: .continuous)
                        .fill(cardBackground)
                        .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).strokeBorder(cardBorder, lineWidth: 0.75))
                )

                if enabled {
                    VStack(alignment: .leading, spacing: 12) {
                        Text(t("落地服务器配置"))
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(Color(.secondaryLabel))
                            .padding(.horizontal, 4)

                        VStack(spacing: 12) {
                            VStack(alignment: .leading, spacing: 6) {
                                Text(t("服务器地址（IP 或域名）"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.secondaryLabel))
                                TextField("vps.example.com / 203.0.113.10", text: $host)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .keyboardType(.URL)
                                    .padding(12)
                                    .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                Text(t("SOCKS5 端口"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.secondaryLabel))
                                TextField("1080", text: $portText)
                                    .keyboardType(.numberPad)
                                    .padding(12)
                                    .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                Text(t("用户名（可选）"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.secondaryLabel))
                                TextField(t("无认证可留空"), text: $username)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .padding(12)
                                    .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }

                            VStack(alignment: .leading, spacing: 6) {
                                Text(t("密码（可选）"))
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(Color(.secondaryLabel))
                                SecureField(t("无认证可留空"), text: $password)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                                    .padding(12)
                                    .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                            }
                            Divider()
                                .padding(.vertical, 2)

                            Toggle(isOn: $blockQuicUDP) {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(t("阻止代理 QUIC (UDP 443)"))
                                        .font(.subheadline.weight(.medium))
                                    Text(t("强制浏览器与 App 回落 TCP 经落地机出口，避免双跳时 UDP 走 WARP 导致 IP 出口分裂"))
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                }
                            }
                            .tint(DSTheme.sapphire)

                        }
                        .padding(16)
                        .background(
                            RoundedRectangle(cornerRadius: 18, style: .continuous)
                                .fill(cardBackground)
                                .overlay(RoundedRectangle(cornerRadius: 18, style: .continuous).strokeBorder(cardBorder, lineWidth: 0.75))
                        )
                    }
                }

                VStack(alignment: .leading, spacing: 6) {
                    Label(t("使用说明"), systemImage: "info.circle")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color(.secondaryLabel))
                    Text(t("开启后，目标网站仅看到你的自建落地服务器 IP，Cloudflare 节点也无法看到你的实际访问目标；但网络延迟会叠加两跳，请确保落地服务器支持 SOCKS5 TCP 转发。"))
                        .font(.caption)
                        .foregroundStyle(Color(.secondaryLabel))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 6)

                if enabled {
                    VStack(alignment: .leading, spacing: 8) {
                        Button {
                            runConnectivityTest()
                        } label: {
                            HStack(spacing: 8) {
                                if testing {
                                    ProgressView()
                                        .controlSize(.small)
                                } else {
                                    Image(systemName: "bolt.horizontal.circle")
                                }
                                Text(testing ? t("正在测试 SOCKS5 握手...") : t("测试落地连通性"))
                                    .font(.subheadline.weight(.semibold))
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                            .background(Color(.tertiarySystemFill), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                            .foregroundStyle(DSTheme.sapphire)
                        }
                        .buttonStyle(.plain)
                        .disabled(testing)

                        if let status = testStatus {
                            HStack(spacing: 6) {
                                Image(systemName: status.ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                                    .foregroundStyle(status.ok ? DSTheme.emerald : .orange)
                                Text(status.text)
                                    .font(.caption)
                                    .foregroundStyle(status.ok ? Color(.label) : .orange)
                            }
                            .padding(.horizontal, 6)
                        }
                    }
                }

                Button {
                    save()
                } label: {
                    Text(t("保存并应用"))
                        .font(.body.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(DSTheme.sapphire, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .foregroundStyle(.white)
                }
                .buttonStyle(.plain)
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 28)
        }
        .background(Color(.systemGroupedBackground))
        .scrollIndicators(.hidden)
        .navigationTitle(t("双跳出口"))
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            enabled = model.settings.exitProxyEnabled
            host = model.settings.exitProxyHost
            portText = String(model.settings.exitProxyPort)
            username = model.settings.exitProxyUsername
            password = model.settings.exitProxyPassword
            blockQuicUDP = model.settings.exitProxyBlockQuicUDP
        }
        .alert(t("配置提示"), isPresented: Binding(get: { errorMessage != nil }, set: { if !$0 { errorMessage = nil } })) {
            Button(t("好"), role: .cancel) { errorMessage = nil }
        } message: {
            Text(errorMessage ?? "")
        }
    }

    private func save() {
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsedPort = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        if enabled {
            guard UserSettings.isValidExitProxyHost(trimmedHost) else {
                errorMessage = t("请输入有效的落地服务器 IP 或域名（例如 vps.example.com 或 203.0.113.10）。")
                return
            }
            guard (1...65535).contains(parsedPort) else {
                errorMessage = t("端口号应为 1–65535 之间的整数。")
                return
            }
        }
        var next = model.settings
        next.exitProxyEnabled = enabled
        next.exitProxyHost = trimmedHost
        next.exitProxyPort = (1...65535).contains(parsedPort) ? parsedPort : 1080
        next.exitProxyUsername = username.trimmingCharacters(in: .whitespacesAndNewlines)
        next.exitProxyPassword = password
        next.exitProxyBlockQuicUDP = blockQuicUDP
        do {
            try model.applySettings(next)
            dismiss()
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func runConnectivityTest() {
        let trimmedHost = host.trimmingCharacters(in: .whitespacesAndNewlines)
        let parsedPort = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        guard UserSettings.isValidExitProxyHost(trimmedHost) else {
            testStatus = (false, t("请输入有效的落地服务器 IP 或域名。"))
            return
        }
        guard (1...65535).contains(parsedPort) else {
            testStatus = (false, t("端口号应为 1–65535 之间的整数。"))
            return
        }
        testing = true
        testStatus = nil
        Task {
            do {
                let outcome = try await ExitProxyTester.test(
                    host: trimmedHost, port: parsedPort,
                    username: username, password: password
                )
                await MainActor.run {
                    testing = false
                    testStatus = (true, "\(t("连通正常")) · \(outcome.rttMS) ms · \(outcome.authDescription)")
                }
            } catch {
                await MainActor.run {
                    testing = false
                    testStatus = (false, error.localizedDescription)
                }
            }
        }
    }
}
