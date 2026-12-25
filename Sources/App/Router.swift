import Foundation
import NetworkExtension
import SwiftUI
import SystemExtensions
import ServiceManagement

@MainActor
final class Router: ObservableObject {
    @Published private(set) var routeGroups = RouteGroups()
    @Published private(set) var busy = false
    @Published private(set) var enabled = false
    @Published private(set) var connection: NEVPNStatus = .invalid
    @Published private(set) var error: String?
    @Published private(set) var proxyPermission = ProxyPermission.isInstalled
    @Published private(set) var recoveryPending = false
    @Published private(set) var activeExternalTunnels: [ExternalTunnel] = []
    @Published private(set) var networkWarning: String?
    @Published private(set) var startAtLogin = UserDefaults.standard.bool(forKey: "startRulesAtLogin")
    @Published private var awaitingApproval = false
    @Published private var preparingPermission = false

    private var manager: NETransparentProxyManager?
    private let activation = ExtensionActivation()
    private var tun: TunSession?
    private var terminating = false
    private var extensionID: String { (Bundle.main.bundleIdentifier ?? "") + ".proxy" }
    var isInstallable: Bool {
        Bundle.main.object(forInfoDictionaryKey: "SplitLaneRoutingBuild") as? Bool == true
    }
    private var isLocal: Bool {
        Bundle.main.object(forInfoDictionaryKey: "SplitLaneEngineSHA") != nil
    }
    var isProxyMode: Bool { Bundle.main.object(forInfoDictionaryKey: "SplitLaneProxyOverlaySHA") != nil }
    var canRoute: Bool { isInstallable || isLocal }
    var canConfigureSystemTimeZone: Bool { isLocal }
    private var systemTimeZone: String? { UserDefaults.standard.string(forKey: SystemTimeZoneCommand.preference) }
    private var asksForPassword: Bool { UserDefaults.standard.object(forKey: "askPasswordForRules") as? Bool ?? true }
    var startTitle: String {
        isProxyMode && !proxyPermission && !asksForPassword ? "Разрешить и включить" : "Включить правила"
    }
    var wantsRouting: Bool { isLocal ? tun != nil : enabled }
    var rulesLocked: Bool {
        busy || wantsRouting || recoveryPending || (isInstallable && ![.invalid, .disconnected].contains(connection))
    }
    var isRouting: Bool { (isLocal ? enabled : connection == .connected) && !busy }
    var hasRules: Bool { routeGroups.groups.contains { !$0.apps.isEmpty || (isProxyMode && $0.route.hasDestinations) } }
    var status: String {
        if isLocal {
            if busy {
                if recoveryPending { return "Восстанавливаем сеть…" }
                if tun?.stopping == true { return "Восстанавливаем системные маршруты…" }
                if preparingPermission { return "Подтверди настройку SplitLane в окне macOS" }
                return isProxyMode && proxyPermission
                    ? "Применяем сетевые настройки…" : "Может потребоваться пароль Mac"
            }
            if enabled {
                if isProxyMode {
                    if routeGroups.rules.isEmpty { return "Правила для всего Mac включены" }
                    return routeGroups.rules.contains(where: \.usesTUNInProxyMode)
                        ? "Правила включены · перехват TCP/UDP (TUN)" : "Правила включены · HTTP и HTTPS"
                }
                return "Правила включены для новых соединений"
            }
            if wantsRouting { return "Ожидаем активное подключение…" }
            if recoveryPending { return "Требуется восстановление сети" }
            return "Правила выключены"
        }
        if !isInstallable { return "Предпросмотр · правила сохранены на этом Mac" }
        if awaitingApproval { return "Ожидает разрешения в Системных настройках" }
        if busy { return "Применяем правила…" }
        if isRouting { return "Правила включены для новых соединений" }
        if enabled { return "Расширение сети пока не подключено" }
        return "Правила выключены"
    }

    init() {
        do { routeGroups = try RouteGroups.load(from: .standard) }
        catch {
            self.error = "Не удалось открыть сохранённые сетевые группы."
            SplitLaneLog.error("router", "Failed to load saved route groups: \(error.localizedDescription)")
        }
        recoveryPending = isProxyMode && ProxyOverlaySettings.recoveryPending
        SplitLaneLog.info("router", "Initialized mode=\(isProxyMode ? "proxy" : (isLocal ? "tun" : (isInstallable ? "extension" : "preview"))) groups=\(routeGroups.groups.count) apps=\(routeGroups.rules.count) passwordless=\(proxyPermission) recoveryPending=\(recoveryPending)")
    }

    func setStartAtLogin(_ enable: Bool) {
        do {
            if enable {
                try SMAppService.mainApp.register()
            } else if SMAppService.mainApp.status != .notRegistered {
                try SMAppService.mainApp.unregister()
            }
            startAtLogin = enable
            UserDefaults.standard.set(enable, forKey: "startRulesAtLogin")
            error = enable && SMAppService.mainApp.status == .requiresApproval
                ? "Разреши запуск SplitLane в настройках macOS, в разделе «Объекты входа»." : nil
        } catch { self.error = error.localizedDescription }
    }

    func startIfRequested() {
        guard isProxyMode, startAtLogin, SMAppService.mainApp.status == .enabled,
              hasRules, !busy, !recoveryPending else { return }
        startLocal()
    }

    func refresh() async {
        if isProxyMode && !busy && !wantsRouting {
            recoveryPending = ProxyOverlaySettings.recoveryPending
        }
        guard isInstallable else { return }
        do {
            manager = try await loadManager()
            enabled = manager?.isEnabled == true
            updateConnectionStatus()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func updateConnectionStatus() {
        connection = manager?.connection.status ?? .invalid
    }

    func save(_ group: RouteGroup, credentials: ProxyCredentials?, apps: [GroupApp]) async throws {
        guard !rulesLocked else { throw TunConfiguration.failure("Сначала выключи сетевые правила.") }
        if let identifier = group.timeZoneIdentifier, TimeZone(identifier: identifier) == nil {
            throw TunConfiguration.failure("Выбери доступный часовой пояс.")
        }
        guard credentials == nil || (!isInstallable && credentials?.isValid(for: group.route.kind) == true) else {
            throw TunConfiguration.failure("Проверь логин и пароль прокси.")
        }
        var group = group
        let groupID = group.id
        let previousID = routeGroups.groups.first { $0.id == groupID }?.route.proxyCredentialID
        group.route.proxyCredentialID = credentials == nil ? nil : groupID
        var updated = routeGroups
        updated.save(group, assigning: apps)
        guard credentials != nil || previousID != nil else {
            try store(updated)
            return
        }
        try await storeAfterKeychainChange(updated) {
            if let credentials { try credentials.save(groupID) }
            else if let previousID { try ProxyCredentials.remove(previousID) }
        }
    }

    func assign(_ apps: [GroupApp], to groupID: UUID) {
        guard !apps.isEmpty else { return }
        updateGroups { groups in
            for app in apps { groups.assign(app, to: groupID) }
        }
    }

    func removeApp(_ appID: String, from groupID: UUID) {
        updateGroups { $0.removeApp(appID, from: groupID) }
    }

    func removeGroup(_ groupID: UUID) {
        guard let id = routeGroups.groups.first(where: { $0.id == groupID })?.route.proxyCredentialID else {
            updateGroups { $0.removeGroup(groupID) }
            return
        }
        Task {
            guard !rulesLocked else { return }
            var updated = routeGroups
            updated.removeGroup(groupID)
            do { try await storeAfterKeychainChange(updated) { try ProxyCredentials.remove(id) } }
            catch { self.error = error.localizedDescription }
        }
    }

    func toggle() {
        if isLocal {
            guard !busy, !recoveryPending else { return }
            if let tun {
                busy = true
                tun.stop()
            } else {
                startLocal()
            }
        } else {
            guard enabled || !rulesLocked else { return }
            apply(routeGroups, enable: !enabled)
        }
    }

    func recoverLocalNetwork() {
        guard isProxyMode, recoveryPending, !busy, !wantsRouting else { return }
        SplitLaneLog.notice("router", "User triggered network recovery")
        busy = true
        error = nil
        Task {
            defer {
                recoveryPending = ProxyOverlaySettings.recoveryPending
                busy = false
            }
            do {
                try await Task.detached(priority: .userInitiated) { try TunSession.recoverNetwork() }.value
                SplitLaneLog.notice("router", "Network recovery succeeded recoveryPending=\(ProxyOverlaySettings.recoveryPending)")
            } catch {
                self.error = error.localizedDescription
                SplitLaneLog.error("router", "Network recovery failed: \(error.localizedDescription)")
            }
        }
    }

    @discardableResult
    func beginTermination() -> Bool {
        terminating = true
        return stopLocal()
    }

    @discardableResult
    func stopLocal() -> Bool {
        guard let tun else { return false }
        busy = true
        tun.stop()
        return true
    }

    func setProxyPermission(_ allowed: Bool) {
        guard isProxyMode, !rulesLocked else { return }
        SplitLaneLog.notice("router", "Updating passwordless helper permission allowed=\(allowed)")
        busy = true
        error = nil
        preparingPermission = true
        Task {
            defer {
                proxyPermission = ProxyPermission.isInstalled
                preparingPermission = false
                busy = false
            }
            do {
                try await Task.detached(priority: .userInitiated) { try ProxyPermission.setInstalled(allowed) }.value
                UserDefaults.standard.set(!allowed, forKey: "askPasswordForRules")
                SplitLaneLog.notice("router", "Passwordless helper permission updated installed=\(ProxyPermission.isInstalled)")
            } catch {
                self.error = error.localizedDescription
                SplitLaneLog.error("router", "Passwordless helper permission update failed: \(error.localizedDescription)")
            }
        }
    }

    private func startLocal() {
        busy = true
        error = nil
        let additionalRoutes = routeGroups.groups.filter { $0.apps.isEmpty && $0.route.hasDestinations }.map(\.route)
        let savedRules = routeGroups.rules
        let useProxy = isProxyMode
        let systemTimeZone = self.systemTimeZone
        let asksForPassword = self.asksForPassword
        let kindsSummary = Dictionary(grouping: routeGroups.groups, by: { $0.route.kind.rawValue })
            .map { "\($0.key):\($0.value.count)" }.sorted().joined(separator: ",")
        SplitLaneLog.notice("router", "Starting routing mode=\(useProxy ? "proxy" : "tun") groups=\(routeGroups.groups.count) rules=\(savedRules.count) kinds=[\(kindsSummary)] timeZone=\(systemTimeZone ?? "none")")
        Task {
            let process = ProcessInfo.processInfo
            // Keep status updates timely while the menu bar panel is closed.
            let activity = process.beginActivity(options: .userInitiatedAllowingIdleSystemSleep,
                                                 reason: "SplitLane routing")
            defer {
                process.endActivity(activity)
                tun = nil
                networkWarning = nil
                activeExternalTunnels = []
                enabled = false
                preparingPermission = false
                proxyPermission = ProxyPermission.isInstalled
                recoveryPending = useProxy && ProxyOverlaySettings.recoveryPending
                busy = false
                SplitLaneLog.info("router", "Routing lifecycle ended recoveryPending=\(recoveryPending) error=\(self.error ?? "none")")
            }
            do {
                let configuration = try await Task.detached(priority: .userInitiated) { () -> LocalRoutingConfiguration in
                    if useProxy {
                        let proxy = try ProxyRoutingConfiguration.make(rules: savedRules, additionalRoutes: additionalRoutes)
                        guard let engine = Bundle.main.url(forAuxiliaryExecutable: "sing-box") else {
                            throw TunConfiguration.failure("В сборке отсутствует сетевой движок.")
                        }
                        try ProxyRoutingConfiguration.checkOwnerLookup(engine: engine)
                        return .proxy(proxy)
                    }
                    return .tun(try TunConfiguration.make(rules: savedRules))
                }.value
                if case .proxy = configuration,
                   ProxyPermission.isInstalled || !asksForPassword, !ProxyPermission.matchesCurrentBuild {
                    SplitLaneLog.info("router", "Refreshing installed passwordless helper for current build")
                    preparingPermission = true
                    try await Task.detached(priority: .userInitiated) { try ProxyPermission.setInstalled(true) }.value
                    proxyPermission = ProxyPermission.isInstalled
                    preparingPermission = false
                }
                guard !terminating else { return }
                let session = try TunSession(configuration: configuration, timeZone: systemTimeZone)
                tun = session
                var nextLogCheck = ContinuousClock.now + .seconds(60)
                while session.isRunning {
                    do {
                        try session.renewLease()
                    } catch {
                        busy = true
                        self.error = error.localizedDescription
                        SplitLaneLog.error("router", "Failed to renew session lease: \(error.localizedDescription)")
                        session.stop()
                    }
                    if !session.stopping {
                        let ready = session.isReady
                        let active = session.activeExternalTunnels
                        if active != activeExternalTunnels { activeExternalTunnels = active }
                        let warning = session.networkWarning
                        if warning != networkWarning { networkWarning = warning }
                        if enabled != ready {
                            enabled = ready
                            SplitLaneLog.notice("router", ready ? "Routing rules active" : "Waiting for active connection")
                        }
                        if ready && busy { busy = false }
                    }
                    if useProxy && ContinuousClock.now >= nextLogCheck {
                        SplitLaneLog.truncateIfOversized(for: .proxyEngine)
                        nextLogCheck = ContinuousClock.now + .seconds(60)
                    }
                    try? await Task.sleep(for: .seconds(1))
                }
                if let failure = session.finish() {
                    error = failure
                    SplitLaneLog.error("router", "Routing session ended with error: \(failure)")
                }
            } catch {
                self.error = error.localizedDescription
                SplitLaneLog.error("router", "Routing start failed: \(error.localizedDescription)")
            }
        }
    }

    private func updateGroups(_ update: (inout RouteGroups) -> Void) {
        guard !rulesLocked else { return }
        var updated = routeGroups
        update(&updated)
        do { try store(updated) }
        catch { self.error = error.localizedDescription }
    }

    private func loadManager() async throws -> NETransparentProxyManager? {
        try await NETransparentProxyManager.loadAllFromPreferences().first {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionID
        }
    }

    private func store(_ updated: RouteGroups) throws {
        store(updated, data: try updated.encoded())
    }

    private func storeAfterKeychainChange(_ updated: RouteGroups,
                                          change: @escaping @Sendable () throws -> Void) async throws {
        let data = try updated.encoded()
        busy = true
        defer { busy = false }
        try await Task.detached(priority: .userInitiated, operation: change).value
        store(updated, data: data)
    }

    private func store(_ updated: RouteGroups, data: Data) {
        UserDefaults.standard.set(data, forKey: RouteGroups.defaultsKey)
        routeGroups = updated
        error = nil
    }

    private func apply(_ updated: RouteGroups, enable: Bool) {
        guard isInstallable, !busy else { return }
        busy = true
        error = nil
        Task {
            defer {
                busy = false
                awaitingApproval = false
                updateConnectionStatus()
            }
            do {
                let data = try RuleConfiguration.encode(updated.rules)
                if enable {
                    try await activation.activate(identifier: extensionID) { self.awaitingApproval = true }
                    awaitingApproval = false
                }

                let proxy = try await loadManager() ?? NETransparentProxyManager()
                let config = NETunnelProviderProtocol()
                config.providerBundleIdentifier = extensionID
                config.serverAddress = "SplitLane"
                config.providerConfiguration = [RuleConfiguration.key: data]
                proxy.protocolConfiguration = config
                proxy.localizedDescription = "SplitLane"
                proxy.isEnabled = enable
                try await proxy.saveToPreferences()
                manager = proxy
                enabled = enable
                try await proxy.loadFromPreferences()
                if enable && [.invalid, .disconnected].contains(proxy.connection.status) {
                    try proxy.connection.startVPNTunnel()
                }
                if !enable { proxy.connection.stopVPNTunnel() }
            } catch {
                self.error = error.localizedDescription
                await refresh()
            }
        }
    }
}

@MainActor
private final class ExtensionActivation: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    private var pending: CheckedContinuation<Void, Error>?
    private var approval: (() -> Void)?

    func activate(identifier: String, needsApproval: @escaping () -> Void) async throws {
        try await withCheckedThrowingContinuation { continuation in
            pending = continuation
            approval = needsApproval
            let request = OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
        }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        approval?()
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if result == .completed {
            pending?.resume()
            clear()
        } else {
            self.request(request, didFailWithError: NSError(domain: "SplitLane", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Для подключения расширения перезагрузи Mac."
            ]))
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        pending?.resume(throwing: error)
        clear()
    }

    private func clear() {
        pending = nil
        approval = nil
    }
}
