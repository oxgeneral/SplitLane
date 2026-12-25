import Foundation

enum CorporateRoutingCheck {
    static func run() throws {
        try checkRecovery()
        let owner = "/opt/company/vpn"
        func socket(_ unit: Int, pid: Int = 51) -> String {
            "kctl 0 0 20 40 256 256 service:\(pid) 00182 0 0 0 0 1 0 0 \(unit) 5 com.apple.net.utun_control"
        }
        let addresses = ["utun5 inet 198.18.0.1", "utun6 inet 10.1.1.8", "utun10 inet 10.2.1.9",
                         "utun7 inet \(PacketRoutingConfiguration.ipv4)", "utun8 inet6 fe80::1%utun8"]
        func discover(_ rows: String) -> [ExternalTunnel] {
            ExternalTunnel.unique(in: rows, addresses: addresses) { $0 == 51 ? owner : nil }
        }
        precondition(discover(socket(7)) == [ExternalTunnel(id: owner, interface: "utun6")])
        precondition(discover(socket(7, pid: 52) + "\n" + socket(11)) == [ExternalTunnel(id: owner, interface: "utun10")])
        precondition(discover(socket(7) + "\n" + socket(11)).isEmpty)
        precondition(discover(socket(8)).isEmpty && discover(socket(9)).isEmpty && discover("").isEmpty)

        precondition(NetworkPolicy.tokens("*.Corp.Example.,  team.example", zones: true) == ["corp.example", "team.example"])
        for bad in ["127.0.0.1", "0.0.0.0", "224.1.2.3", "::1", "fe80::1", "10.1.2.3\npass", "10.1.2.3\0", "::ffff:127.0.0.1"] {
            precondition(NetworkPolicy.ip(bad) == nil)
        }
        for bad in ["*", "not a domain", "invalid..example", "-bad.example", "10.1.2.333", "a.example/80"] {
            precondition(NetworkPolicy.domain(bad) == nil)
        }

        let manual = HostRoute(interface: "utun6", gateway: nil)
        let table = HostRouteTable("""
        default 192.0.2.1 UGScIg en0
        10.1.1.1 link#25 UHS utun6
        10.1.1.1 link#24 UHWIig utun5
        10.1.1.2 link#25 UHS12 utun6
        192.0.2.40 192.0.2.1 UGHS12 en0
        """)
        precondition(table.gateways["en0"] == "192.0.2.1")
        precondition(table.hosts["10.1.1.1"] == manual && !table.owns("10.1.1.1", route: manual))
        precondition(table.owns("10.1.1.2", route: manual))
        precondition(!table.owns("10.1.1.2", route: HostRoute(interface: "utun5", gateway: nil)))
        precondition(!table.owns("192.0.2.40", route: HostRoute(interface: "en0", gateway: "192.0.2.2")))
        precondition(!HostRoute(interface: "en0\npass", gateway: "192.0.2.2").valid)
        let guardRule = DestinationGuard(address: "10.1.1.2", route: manual)
        let unavailable = DestinationGuard(address: "2001:db8::1", route: nil)
        precondition(guardRule.filter.contains("block drop out quick on ! utun6"))
        precondition(unavailable.filter == unavailable.block && !unavailable.filter.contains("pass"))
        try Check.checkPacketFilterExpansion(guardRule.filter + unavailable.filter +
            PacketRoutingConfiguration.filter(owner: getuid(), interface: "utun42", capturesTCP: true))

        var work = Route(kind: .externalVPN, target: owner, dns: .custom, dnsServers: ["10.1.1.1", "10.1.1.2"])
        let policy = try Route.policies(for: [work])
        precondition(policy.count == 1 && policy[0].hosts.isEmpty && policy[0].matchDomains.isEmpty)
        precondition(policy[0].servers == work.dnsServers)
        precondition(!Route(kind: .externalVPN, target: "utun6").isValid)
        precondition(!Route(kind: .externalVPN, target: owner, dns: .custom, dnsServers: []).isValid)
        if Bundle(path: "/Applications/Safari.app")?.executableURL != nil {
            let client = AppRule(name: "Safari", path: "/Applications/Safari.app", signingID: "com.apple.Safari",
                                 route: work, useTUN: false)
            let group = try ProxyRoutingConfiguration.make(rules: [client])
            let json = String(decoding: group.data, as: UTF8.self)
            precondition(group.packetRules.first?.relayID != nil && group.policies == policy)
            precondition(!json.contains("1.1.1.1") && !json.contains("utun6") && json.contains("splitlane-external:"))
            try checkEngine(group.data)
        }
        work.destinations = ["10.1.1.1", "work.corp.example"]
        work.dnsZones = ["corp.example"]
        precondition(!work.isValid) // Machine-wide rules require explicit opt-in.
        work.macWide = true
        let wifi = Route(kind: .direct, target: "en0", dns: .connection, macWide: true,
                         destinations: ["gateway.example"], dnsZones: ["other.example"])
        let independent = try ProxyRoutingConfiguration.make(rules: [], additionalRoutes: [work, wifi])
        precondition(!independent.hasApps && independent.packetRules.isEmpty)
        precondition(independent.policies[0].matchDomains == ["corp.example", "work.corp.example"])
        try checkEngine(independent.data)
        var duplicate = wifi
        duplicate.destinations = ["10.1.1.1"]
        precondition((try? Route.policies(for: [work, duplicate])) == nil)
        duplicate.destinations = ["other.corp.example"]
        precondition((try? Route.policies(for: [work, duplicate])) == nil)
        duplicate.target = "en0;false"
        precondition((try? Route.policies(for: [duplicate])) == nil)
        var groups = RouteGroups()
        groups.save(RouteGroup(route: work))
        let restored = try JSONDecoder().decode(RouteGroups.self, from: groups.encoded())
        precondition(restored == groups)
    }

    private static func checkEngine(_ data: Data) throws {
        guard let path = ProcessInfo.processInfo.environment["SPLITLANE_TEST_ENGINE"] else { return }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("\(UUID()).json")
        try data.write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = ["check", "-c", file.path]
        try process.run()
        process.waitUntilExit()
        precondition(process.terminationStatus == 0)
    }
}

extension CorporateRoutingCheck {
    static func checkRecovery() throws {
        let journal = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: journal) }
        var actions: [[String]] = []
        let apply: ([String]) throws -> Void = { actions.append($0) }
        var routes = ManagedHostRoutes(journal: journal, command: apply)
        let old = HostRoute(interface: "utun6", gateway: nil)
        let new = HostRoute(interface: "utun9", gateway: nil)
        let manual = "10.1.1.1 link#25 UHS utun6\n"
        let initial = ["inet": HostRouteTable(manual)]
        var ready = try routes.reconcile(["10.1.1.1": old, "10.1.1.2": old], current: initial)
        precondition(ready == Set(["10.1.1.1", "10.1.1.2"]))
        precondition(actions == [old.arguments("add", address: "10.1.1.2")])
        precondition(routes.owned == ["10.1.1.2": old])
        let applied = ["inet": HostRouteTable(manual + "10.1.1.2 link#25 UHS12 utun6")]
        _ = try routes.reconcile(["10.1.1.1": old, "10.1.1.2": old], current: applied)
        precondition(actions.count == 1)
        ready = try routes.reconcile(["10.1.1.1": new, "10.1.1.2": new], current: applied)
        precondition(ready == ["10.1.1.2"])
        precondition(actions.suffix(2) == [old.arguments("delete", address: "10.1.1.2"),
                                          new.arguments("add", address: "10.1.1.2")])
        let replacement = ["inet": HostRouteTable(manual + "10.1.1.2 link#28 UHS utun9")]
        var recovery = ManagedHostRoutes(journal: journal, command: apply)
        try recovery.recover(current: replacement)
        precondition(actions.count == 3 && !FileManager.default.fileExists(atPath: journal.path))
        _ = try routes.reconcile(["10.1.1.3": new], current: replacement)
        let updated = ["inet": HostRouteTable(manual + "10.1.1.3 link#28 UHS12 utun9")]
        try recovery.recover(current: updated)
        precondition(actions.last == new.arguments("delete", address: "10.1.1.3"))
        precondition(!FileManager.default.fileExists(atPath: journal.path))
    }
}
