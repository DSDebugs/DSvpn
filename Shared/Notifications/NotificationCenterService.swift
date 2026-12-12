import Foundation
import UserNotifications

struct DeliveredNotificationRecord: Equatable, Sendable {
    let identifier: String
    let title: String
    let body: String
    let sound: Bool
}

protocol NotificationDelivering: Sendable {
    func requestAuthorization() async -> Bool
    func schedule(identifier: String, title: String, body: String, sound: Bool) async -> Bool
}

struct UNUserNotificationCenterAdapter: NotificationDelivering {
    func requestAuthorization() async -> Bool {
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            return false
        }
    }

    func schedule(identifier: String, title: String, body: String, sound: Bool) async -> Bool {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        if sound {
            content.sound = .default
        }
        let trigger = UNTimeIntervalNotificationTrigger(timeInterval: 0.2, repeats: false)
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: trigger)
        do {
            try await UNUserNotificationCenter.current().add(request)
            return true
        } catch {
            return false
        }
    }
}

final class NotificationCenterService: @unchecked Sendable {
    static let statusReportIdentifier = "dsvpn.status.report"
    static let importantAlertPrefix = "dsvpn.alert."
    static let testIdentifier = "dsvpn.test.notification"

    private let deliverer: NotificationDelivering
    private let calendar: Calendar

    init(deliverer: NotificationDelivering = UNUserNotificationCenterAdapter(), calendar: Calendar = .current) {
        self.deliverer = deliverer
        self.calendar = calendar
    }

    func requestPermission() async -> Bool {
        await deliverer.requestAuthorization()
    }

    func isWithinQuietHours(date: Date, settings: UserSettings.NotificationSettings) -> Bool {
        guard settings.quietHoursEnabled else { return false }
        let hour = calendar.component(.hour, from: date)
        let start = ((settings.quietStartHour % 24) + 24) % 24
        let end = ((settings.quietEndHour % 24) + 24) % 24
        if start == end { return false }
        if start < end {
            return hour >= start && hour < end
        } else {
            return hour >= start || hour < end
        }
    }

    @discardableResult
    func postStatusReport(
        title: String,
        body: String,
        settings: UserSettings.NotificationSettings,
        now: Date = Date()
    ) async -> Bool {
        guard settings.isEnabled,
              settings.periodicReportEnabled || settings.trafficMilestoneEnabled,
              !isWithinQuietHours(date: now, settings: settings) else {
            return false
        }
        let id = settings.replacePreviousReport
            ? Self.statusReportIdentifier
            : "\(Self.statusReportIdentifier).\(Int(now.timeIntervalSince1970))"
        return await deliverer.schedule(identifier: id, title: title, body: body, sound: settings.soundEnabled)
    }

    @discardableResult
    func postImportantAlert(
        key: String,
        title: String,
        body: String,
        settings: UserSettings.NotificationSettings,
        now: Date = Date()
    ) async -> Bool {
        guard settings.isEnabled,
              settings.importantAlertsEnabled,
              !isWithinQuietHours(date: now, settings: settings) else {
            return false
        }
        let id = "\(Self.importantAlertPrefix)\(key)"
        return await deliverer.schedule(identifier: id, title: title, body: body, sound: settings.soundEnabled)
    }

    @discardableResult
    func postTestNotification(settings: UserSettings.NotificationSettings) async -> Bool {
        return await deliverer.schedule(
            identifier: Self.testIdentifier,
            title: "DSVPN 通知测试",
            body: "通道 B 系统弹窗提醒已就绪，状态播报与重要告警将通过横幅送达。",
            sound: settings.soundEnabled
        )
    }
}
