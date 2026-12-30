import SwiftUI
import UserNotifications

@main
struct SealwaxApp: App {
    @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            ContentView(approver: delegate.approver)
                .task(id: phase) {
                    // Requests also disappear when the Mac answers them, and no notification says so.
                    while phase == .active, !Task.isCancelled {
                        await delegate.approver.refresh()
                        try? await Task.sleep(for: .seconds(5))
                    }
                }
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    let approver = Approver()

    func application(
        _ application: UIApplication, didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        application.registerForRemoteNotifications()
        return true
    }

    func application(
        _ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: any Error
    ) { approver.problem = error.localizedDescription }

    func application(
        _ application: UIApplication, didReceiveRemoteNotification userInfo: [AnyHashable: Any]
    ) async -> UIBackgroundFetchResult {
        await approver.cleanUpNotifications()
        return .newData
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter, willPresent notification: UNNotification
    ) async -> UNNotificationPresentationOptions {
        await approver.refresh()
        return [.sound]
    }
}
