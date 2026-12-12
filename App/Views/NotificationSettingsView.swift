import SwiftUI

struct NotificationSettingsView: View {
    var model: VPNModel
    @State private var testFeedback: String?
    @State private var requestingPermission = false

    private var notifBinding: Binding<UserSettings.NotificationSettings> {
        Binding(
            get: { model.settings.notificationSettings },
            set: { newVal in
                var updated = model.settings
                updated.notificationSettings = newVal
                try? model.applySettings(updated)
            }
        )
    }

    var body: some View {
        ZStack {
            SettingsBentoBackground()

            ScrollView {
                VStack(alignment: .leading, spacing: SettingsBentoMetrics.sectionSpacing) {
                    sectionCard("通知总开关") {
                        Toggle(isOn: Binding(
                            get: { model.settings.notificationSettings.isEnabled },
                            set: { enabled in
                                var updated = model.settings
                                updated.notificationSettings.isEnabled = enabled
                                try? model.applySettings(updated)
                                if enabled {
                                    requestingPermission = true
                                    Task {
                                        let granted = await model.enableNotificationsAndRequestPermission()
                                        requestingPermission = false
                                        if !granted {
                                            testFeedback = "系统未授予通知权限，请在 iOS 设置中允许 DSVPN 发送通知。"
                                        }
                                    }
                                }
                            }
                        )) {
                            HStack(spacing: 12) {
                                SettingsGlassBadge(systemName: "bell.badge.fill", tint: .orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("开启系统弹窗通知")
                                        .font(.body.weight(.medium))
                                    Text("通过横幅弹窗与提示音推送重要事件及状态播报")
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                }
                            }
                        }
                        .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                        .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                        .accessibilityIdentifier("notificationMasterToggle")
                    }

                    if model.settings.notificationSettings.isEnabled {
                        sectionCard("频繁状态播报") {
                            Toggle("定时状态播报", isOn: notifBinding.periodicReportEnabled)
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                            if model.settings.notificationSettings.periodicReportEnabled {
                                hairlineDivider
                                HStack {
                                    Text("播报频率")
                                        .font(.subheadline)
                                    Spacer()
                                    Picker("播报频率", selection: notifBinding.periodicIntervalMinutes) {
                                        Text("15 分钟").tag(15)
                                        Text("30 分钟").tag(30)
                                        Text("1 小时").tag(60)
                                        Text("2 小时").tag(120)
                                    }
                                    .pickerStyle(.menu)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, 10)
                            }

                            hairlineDivider

                            Toggle("流量里程碑播报", isOn: notifBinding.trafficMilestoneEnabled)
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                            if model.settings.notificationSettings.trafficMilestoneEnabled {
                                hairlineDivider
                                HStack {
                                    Text("里程碑步长")
                                        .font(.subheadline)
                                    Spacer()
                                    Picker("里程碑步长", selection: notifBinding.trafficMilestoneMB) {
                                        Text("100 MB").tag(100)
                                        Text("500 MB").tag(500)
                                        Text("1 GB").tag(1024)
                                    }
                                    .pickerStyle(.menu)
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, 10)
                            }

                            hairlineDivider

                            Toggle(isOn: notifBinding.replacePreviousReport) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("覆盖上一条播报")
                                    Text("避免高频提醒在通知中心堆积刷屏")
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                }
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)
                        }

                        sectionCard("重要事件与勿扰") {
                            Toggle(isOn: notifBinding.importantAlertsEnabled) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("重要事件实时告警")
                                    Text("异常断线、节点缺失严格阻断、GLaDOS 配额预警")
                                        .font(.caption)
                                        .foregroundStyle(Color(.secondaryLabel))
                                }
                            }
                            .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                            .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                            hairlineDivider

                            Toggle("通知提示音", isOn: notifBinding.soundEnabled)
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                            hairlineDivider

                            Toggle("夜间勿扰时段", isOn: notifBinding.quietHoursEnabled)
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, SettingsBentoMetrics.rowVerticalPadding)

                            if model.settings.notificationSettings.quietHoursEnabled {
                                hairlineDivider
                                HStack(spacing: 8) {
                                    Text("勿扰区间")
                                        .font(.subheadline)
                                        .fixedSize(horizontal: true, vertical: false)
                                    Spacer(minLength: 8)
                                    HStack(spacing: 4) {
                                        Picker("开始", selection: notifBinding.quietStartHour) {
                                            ForEach(0..<24, id: \.self) { h in
                                                Text(String(format: "%02d:00", h))
                                                    .monospacedDigit()
                                                    .tag(h)
                                            }
                                        }
                                        .pickerStyle(.menu)
                                        .labelsHidden()
                                        .fixedSize(horizontal: true, vertical: false)

                                        Text("至")
                                            .font(.caption)
                                            .foregroundStyle(Color(.secondaryLabel))
                                            .fixedSize(horizontal: true, vertical: false)

                                        Picker("结束", selection: notifBinding.quietEndHour) {
                                            ForEach(0..<24, id: \.self) { h in
                                                Text(String(format: "%02d:00", h))
                                                    .monospacedDigit()
                                                    .tag(h)
                                            }
                                        }
                                        .pickerStyle(.menu)
                                        .labelsHidden()
                                        .fixedSize(horizontal: true, vertical: false)
                                    }
                                }
                                .padding(.horizontal, SettingsBentoMetrics.rowHorizontalPadding)
                                .padding(.vertical, 10)
                            }
                        }
                    }

                    Button {
                        Task {
                            let ok = await model.sendTestNotification()
                            testFeedback = ok ? "已发送测试通知，请留意顶部横幅弹窗。" : "发送失败，请检查系统通知权限。"
                        }
                    } label: {
                        HStack {
                            Image(systemName: "paperplane.fill")
                            Text("发送测试弹窗通知")
                                .font(.body.weight(.semibold))
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                        .background(DSTheme.sapphire, in: RoundedRectangle(cornerRadius: 16, style: .continuous))
                        .foregroundStyle(.white)
                    }
                    .buttonStyle(.plain)
                    .disabled(requestingPermission)
                    .accessibilityIdentifier("sendTestNotificationButton")

                    if let testFeedback {
                        Text(testFeedback)
                            .font(.caption)
                            .foregroundStyle(Color(.secondaryLabel))
                            .padding(.horizontal, 4)
                    }
                }
                .padding(.horizontal, SettingsBentoMetrics.horizontalPadding)
                .padding(.top, SettingsBentoMetrics.topPadding)
                .padding(.bottom, SettingsBentoMetrics.bottomPadding)
            }
            .scrollIndicators(.hidden)
        }
        .navigationTitle("通知提醒")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func sectionCard<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: SettingsBentoMetrics.headerToCardSpacing) {
            Text(title)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Color(.secondaryLabel))
                .padding(.horizontal, 6)
            VStack(spacing: 0) {
                content()
            }
            .background(SettingsBentoCardSurface())
        }
    }

    private var hairlineDivider: some View {
        Divider()
            .padding(.leading, SettingsBentoMetrics.rowHorizontalPadding)
    }
}
