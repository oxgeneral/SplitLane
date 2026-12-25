import Darwin
import Foundation
import SystemConfiguration

/// Temporary resolver publications are tied to the configd session. The
/// address list and resolver bindings are exchanged over anonymous pipes.
final class NetworkOverlay {
    private let policies: [NetworkPolicy]
    private let store: SCDynamicStore
    private let worker = Process()
    private let input = Pipe()
    private let output = Pipe()
    private let session = UUID().uuidString
    private var publications: [String: SCDynamicStore] = [:]
    private var lastAnswers: [String: [String]] = [:]
    private var retired: [String: ContinuousClock.Instant] = [:]
    private var approved: [String: [String]] = [:]
    private var nextCheck = ContinuousClock.now
    private var previousAddresses: [String] = []
    private var routes = ManagedHostRoutes()
    private var lastWarning = ""
    private let warning: URL
    private let bindings: URL

    init(policies: [NetworkPolicy], store: SCDynamicStore, executable: URL, state: URL) throws {
        self.policies = policies
        self.store = store
        bindings = state.appendingPathComponent(ExternalBinding.filename)
        warning = state.appendingPathComponent("network-warning")
        guard policies.contains(where: \.resolveNames) else { return }
        worker.executableURL = executable
        worker.arguments = ["split-dns"]
        worker.standardInput = input
        worker.standardOutput = output
        worker.standardError = FileHandle.nullDevice
        try worker.run()
        _ = fcntl(input.fileHandleForWriting.fileDescriptor, F_SETNOSIGPIPE, 1)
    }

    private struct Resolver: Encodable {
        let port: UInt16
        let interface: String
        let index: UInt32
        let source: String
        let servers: [String]
        let domains: [String]
        var approved: [String: [String]]
    }

    private func snapshot(_ addresses: [String]) -> [Resolver] {
        let owners = Set(policies.filter { $0.exit == .external }.map(\.target))
        let external = ExternalTunnel.verified(owners: owners)
        let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/.*/DNS" as CFString) as? [String] ?? []
        var servers: [String: [String]] = [:]
        for key in keys where !key.contains("/SplitLane-") {
            guard let dns = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let values = dns["ServerAddresses"] as? [String] else { continue }
            let prefix = String(key.dropLast(3))
            let names = ["IPv4", "IPv6"].compactMap { family in
                (SCDynamicStoreCopyValue(store, (prefix + family) as CFString) as? [String: Any])?["InterfaceName"] as? String
            }
            guard let name = names.first ?? dns["InterfaceName"] as? String,
                  (dns["InterfaceName"] as? String ?? name) == name else { continue }
            servers[name, default: []] += values.compactMap(NetworkPolicy.ip)
        }
        let capture = DefaultNetwork.splitLaneCaptureInterfaces()
        return policies.map { policy in
            var selected: String?
            switch policy.exit {
            case .direct: selected = policy.target
            case .external: selected = external.first { $0.id == policy.target }?.interface
            case .profile: selected = vpnInterface(profileID: policy.target)
            case .provider:
                let interfaces = vpnProviderInterfaces(Set(policy.providers))
                selected = interfaces.count == 1 ? interfaces.first : nil
            }
            let name = selected ?? ""
            let source = addresses.lazy.filter { $0.hasPrefix(name + " ") }
                .compactMap { NetworkPolicy.ip(String($0.split(separator: " ").last ?? "")) }.first ?? ""
            let connected = !source.isEmpty && !capture.contains(name) &&
                (policy.exit == .direct || DefaultNetwork.isTunnelInterface(name))
            let upstream = policy.servers.isEmpty ? Array((servers[name] ?? []).prefix(8)) : policy.servers
            return Resolver(port: policy.port, interface: name, index: connected ? if_nametoindex(name) : 0,
                            source: source, servers: upstream, domains: policy.domains,
                            approved: approved.filter { policy.domains.contains($0.key) })
        }
    }

    private func exchange(_ resolvers: [Resolver]) throws -> [String: [String]] {
        let active = zip(policies, resolvers).compactMap { $0.resolveNames ? $1 : nil }
        guard !active.isEmpty else { return [:] }
        var request = try JSONEncoder().encode(active)
        request.append(10)
        try input.fileHandleForWriting.write(contentsOf: request)
        let file = output.fileHandleForReading
        var pipe = pollfd(fd: file.fileDescriptor, events: Int16(POLLIN), revents: 0)
        var data = Data()
        // Foundation's read(upToCount:) can wait for the full count on a pipe.
        var chunk = [UInt8](repeating: 0, count: 16_384)
        while data.count <= 1_048_576 {
            guard poll(&pipe, 1, 2000) > 0 else { break }
            let count = Darwin.read(file.fileDescriptor, &chunk, chunk.count)
            guard count > 0 else { break }
            data.append(contentsOf: chunk.prefix(count))
            if data.last == 10 { return try JSONDecoder().decode([String: [String]].self, from: data) }
        }
        throw TunConfiguration.failure("Локальный DNS SplitLane не ответил. Проверь доступность портов DNS.")
    }

    private func publish() throws {
        for policy in policies where !policy.matchDomains.isEmpty {
            let key = "State:/Network/Service/SplitLane-\(session)-\(policy.port)/DNS"
            let settings: [String: Any] = [
                "ServerAddresses": ["127.0.0.1"], "ServerPort": Int(policy.port),
                "SupplementalMatchDomains": policy.matchDomains, "SupplementalMatchDomainsNoSearch": 1,
                "SearchOrder": 1
            ]
            if let current = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any] {
                guard NSDictionary(dictionary: current).isEqual(to: settings) else {
                    throw TunConfiguration.failure("Временная настройка DNS изменилась извне.")
                }
                continue
            }
            guard let publisher = SCDynamicStoreCreate(nil, "SplitLane DNS" as CFString, nil, nil),
                  SCDynamicStoreAddTemporaryValue(publisher, key as CFString, settings as CFDictionary) else {
                throw TunConfiguration.failure("Не удалось применить временные зоны DNS.")
            }
            publications[key] = publisher
        }
    }

    func check(protection: PacketCapture?) throws {
        if policies.contains(where: \.resolveNames), !worker.isRunning {
            throw TunConfiguration.failure("Локальный DNS SplitLane остановился.")
        }
        let addresses = PacketRoutingConfiguration.liveAddressSnapshot()
        guard addresses != previousAddresses || ContinuousClock.now >= nextCheck else { return }
        previousAddresses = addresses
        nextCheck = .now + .seconds(1)
        var resolvers = snapshot(addresses)
        if policies.contains(where: { $0.exit == .external }) {
            var leases: [ExternalBinding] = []
            for (policy, resolver) in zip(policies, resolvers) where policy.exit == .external && resolver.index > 0 {
                leases.append(ExternalBinding(owner: policy.target, interface: resolver.interface,
                                              index: resolver.index, source: resolver.source))
            }
            try JSONEncoder().encode(leases).write(to: bindings, options: .atomic)
            guard chmod(bindings.path, 0o644) == 0 else { throw TunConfiguration.failure("Не удалось передать выход VPN.") }
        }
        let answers = try exchange(resolvers)
        var message = ""
        for (policy, resolver) in zip(policies, resolvers) {
            if resolver.index == 0 { message = "Выход недоступен. Его адреса и DNS заблокированы." }
            else if resolver.servers.isEmpty && policy.resolveNames {
                message = "У выхода нет DNS. Укажи DNS-серверы в группе."
            }
            for name in policy.domains {
                // Keep guarding cached addresses while the tunnel is down.
                if let ips = answers[name] {
                    let current = ips.compactMap(NetworkPolicy.ip)
                    for old in lastAnswers[name] ?? [] where !current.contains(old) {
                        retired[old] = .now + .seconds(10)
                    }
                    lastAnswers[name] = current
                }
            }
        }
        if let protection, policies.contains(where: { !$0.hosts.isEmpty }) {
            var owners: [String: Set<Int>] = [:]
            for (index, policy) in policies.enumerated() {
                for host in policy.hosts {
                    let ips = NetworkPolicy.ip(host).map { [$0] } ?? lastAnswers[host] ?? []
                    for ip in ips { owners[ip, default: []].insert(index) }
                }
            }
            let current = try ManagedHostRoutes.tables()
            var desired: [String: HostRoute] = [:]
            for (ip, indices) in owners {
                guard indices.count == 1, let index = indices.first else {
                    message = "Один IP назначен разным группам. Соединения с ним заблокированы."
                    continue
                }
                let resolver = resolvers[index]
                let family = ip.contains(":") ? "inet6" : "inet"
                guard resolver.index > 0, addresses.contains(where: {
                    $0.hasPrefix("\(resolver.interface) \(family) ") &&
                        NetworkPolicy.ip(String($0.split(separator: " ").last ?? "")) != nil
                }) else { continue }
                let hop = current[family]?.gateways[resolver.interface]
                let route = HostRoute(interface: resolver.interface, gateway: hop)
                if route.valid { desired[ip] = route }
            }
            // Install the guard before adding a host route or publishing its DNS answer.
            retired = retired.filter { $0.value > .now && owners[$0.key] == nil }
            let guarded = Set(owners.keys).union(retired.keys)
            try protection.setDestinations(guarded.sorted().map { DestinationGuard(address: $0, route: desired[$0]) })
            let ready = try routes.reconcile(desired, current: current)
            if ready.count != desired.count { message = "Часть маршрутов занята или недоступна. Проверяю повторно." }
            var next: [String: [String]] = [:]
            for (name, ips) in answers {
                let allowed = ips.filter { ready.contains($0) }
                if !allowed.isEmpty { next[name] = allowed }
            }
            if approved != next {
                approved = next
                for index in resolvers.indices {
                    resolvers[index].approved = next.filter { policies[index].domains.contains($0.key) }
                }
                _ = try exchange(resolvers)
            }
            if message.isEmpty && policies.contains(where: { $0.domains.contains { approved[$0] == nil } }) {
                message = "Ожидаем DNS или маршрут для домена."
            }
        }
        try publish()
        if message != lastWarning {
            try Data(message.utf8).write(to: warning, options: .atomic)
            lastWarning = message
        }
    }

    func stop() throws {
        publications.removeAll()
        try? input.fileHandleForWriting.close()
        if worker.isRunning {
            worker.terminate()
            worker.waitUntilExit()
        }
        try? output.fileHandleForReading.close()
        if policies.contains(where: { !$0.hosts.isEmpty }) { try ManagedHostRoutes.recover() }
    }
}

extension ManagedHostRoutes {
    init() {
        self.init(journal: ProxyOverlaySettings.hostJournal) { arguments in
            _ = try PacketCapture.command("/sbin/route", arguments)
        }
    }

    static func tables() throws -> [String: HostRouteTable] {
        var result: [String: HostRouteTable] = [:]
        for family in ["inet", "inet6"] {
            let output = try PacketCapture.command("/usr/sbin/netstat", ["-nr", "-f", family])
            guard output.contains("Destination") else { throw TunConfiguration.failure("Недоступна таблица маршрутов.") }
            result[family] = HostRouteTable(output)
        }
        return result
    }

    static func recover() throws {
        guard FileManager.default.fileExists(atPath: ProxyOverlaySettings.hostJournal.path) else { return }
        var manager = Self()
        try manager.recover(current: tables())
    }
}
