import Foundation
@preconcurrency import Sparkle

/// Keeps the app up to date with Sparkle. An update restarts Sealwax, which would end every request and approved
/// command, so it waits until there are none.
@MainActor @Observable
final class Updates: NSObject {
    /// The version of an update that was found while Sealwax was in the background.
    private(set) var available: String?
    private(set) var canCheck = false
    var installsAutomatically = false {
        didSet { controller?.updater.automaticallyDownloadsUpdates = installsAutomatically }
    }

    private let broker: Broker
    @ObservationIgnored private var controller: SPUStandardUpdaterController?
    @ObservationIgnored private var observation: NSKeyValueObservation?
    @ObservationIgnored private var restart: (() -> Void)?

    init(broker: Broker) {
        self.broker = broker
        super.init()
        // A debug build would replace itself with the released app.
        #if !DEBUG
        let controller = SPUStandardUpdaterController(
            startingUpdater: true, updaterDelegate: self, userDriverDelegate: self)
        installsAutomatically = controller.updater.automaticallyDownloadsUpdates
        self.controller = controller
        observation = controller.updater.observe(\.canCheckForUpdates, options: [.initial, .new]) { [weak self] _, change in
            let canCheck = change.newValue ?? false
            Task { @MainActor in self?.canCheck = canCheck }
        }
        #endif
        broker.onIdle = { [weak self] in self?.restartIfIdle() }
    }

    static var version: String {
        let info = Bundle.main.infoDictionary
        // For the updater, the build number starts with the version: 0.4.0 (1) is 400.1.
        let build = (info?["CFBundleVersion"] as? String)?.split(separator: ".").last ?? "?"
        return "\(info?["CFBundleShortVersionString"] ?? "?") (\(build))"
    }

    func check() { controller?.updater.checkForUpdates() }

    private func restartIfIdle() {
        guard broker.isIdle, let restart else { return }
        self.restart = nil
        Log.write("restarting to update")
        restart()
    }
}

extension Updates: SPUUpdaterDelegate {
    func updater(
        _ updater: SPUUpdater, shouldPostponeRelaunchForUpdate item: SUAppcastItem,
        untilInvokingBlock installHandler: @escaping () -> Void
    ) -> Bool {
        guard !broker.isIdle else { return false }
        Log.write("updating after the last request")
        restart = installHandler
        return true
    }

    func updaterWillRelaunchApplication(_ updater: SPUUpdater) { Opening.staysQuietOnce() }

    /// Sealwax rarely quits, so an update that was downloaded by itself is installed as soon as nothing is running.
    func updater(
        _ updater: SPUUpdater, willInstallUpdateOnQuit item: SUAppcastItem,
        immediateInstallationBlock immediateInstallHandler: @escaping () -> Void
    ) -> Bool {
        restart = immediateInstallHandler
        // Not from inside this call, which Sparkle needs to finish first.
        Task { restartIfIdle() }
        return true
    }
}

extension Updates: @preconcurrency SPUStandardUserDriverDelegate {
    var supportsGentleScheduledUpdateReminders: Bool { true }

    /// Otherwise the menu offers the update, instead of a window that appears behind the others.
    func standardUserDriverShouldHandleShowingScheduledUpdate(
        _ update: SUAppcastItem, andInImmediateFocus immediateFocus: Bool
    ) -> Bool { immediateFocus }

    func standardUserDriverWillHandleShowingUpdate(
        _ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem, state: SPUUserUpdateState
    ) {
        if !handleShowingUpdate { available = update.displayVersionString }
    }

    func standardUserDriverDidReceiveUserAttention(forUpdate update: SUAppcastItem) { available = nil }

    func standardUserDriverWillFinishUpdateSession() { available = nil }
}
