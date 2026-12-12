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

final class ForegroundNotificationDelegate: NSObject, UNUserNotificationCenterDelegate, @unchecked Sendable {
    static let shared = ForegroundNotificationDelegate()

    static func installIfNeeded() {
        let center = UNUserNotificationCenter.current()
        if center.delegate == nil {
            center.delegate = shared
        }
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        [.banner, .list, .sound]
    }
}

struct UNUserNotificationCenterAdapter: NotificationDelivering {
    func requestAuthorization() async -> Bool {
        ForegroundNotificationDelegate.installIfNeeded()
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            return false
        }
    }

    func schedule(identifier: String, title: String, body: String, sound: Bool) async -> Bool {
        ForegroundNotificationDelegate.installIfNeeded()
        let center = UNUserNotificationCenter.current()

        var authStatus = await center.notificationSettings().authorizationStatus
        if authStatus == .notDetermined {
            _ = await requestAuthorization()
            authStatus = await center.notificationSettings().authorizationStatus
        }
        guard authStatus == .authorized || authStatus == .provisional || authStatus == .ephemeral else {
            return false
        }

        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        if sound {
            content.sound = .default
        }
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        do {
            try await center.add(request)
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
        guard settings.isEnabled, settings.importantAlertsEnabled else {
            return false
        }
        let id = "\(Self.importantAlertPrefix)\(key)"
        return await deliverer.schedule(identifier: id, title: title, body: body, sound: settings.soundEnabled)
    }

    @discardableResult
    func postTestNotification(settings: UserSettings.NotificationSettings) async -> Bool {
        let uniqueID = "\(Self.testIdentifier).\(Int(Date().timeIntervalSince1970 * 1000))"
        return await deliverer.schedule(
            identifier: uniqueID,
            title: "DSVPN 通知测试",
            body: "系统弹窗提醒已就绪，异常断线、节点阻断等重要事件将通过横幅送达。",
            sound: settings.soundEnabled
        )
    }
}
