import Foundation

struct ProxyRoutingConfiguration: Sendable {
    static let port = ProxyOverlaySettings.port
    static let proxyTag = "system-proxy"
    private static let webKitNetworkingPattern =
        #"/com\.apple\.WebKit\.Networking\.xpc/Contents/MacOS/com\.apple\.WebKit\.Networking$"#
    let data: Data
    let packetRules: [PacketRoutingRule]
    let policies: [NetworkPolicy]
    let hasApps: Bool

    static func checkOwnerLookup(engine: URL) throws {
        let output = try runCommand(engine.path, ["check-owner"])
        guard output.trimmingCharacters(in: .whitespacesAndNewlines) == "owner-ok" else {
            throw TunConfiguration.failure("SplitLane не может определить, какое приложение открыло соединение. Правила не включены, настройки сети сохранены.")
        }
        SplitLaneLog.info("session", "Proxy TCP and UDP owner checks passed")
    }

    static func make(rules apps: [AppRule], additionalRoutes: [Route] = []) throws -> ProxyRoutingConfiguration {
        guard !apps.isEmpty || additionalRoutes.contains(where: \.hasDestinations) else { throw TunConfiguration.failure("Сначала добавь хотя бы одно правило.") }
        var outbounds: [[String: Any]] = [["type": "direct", "tag": "system"]]
        var dns: [[String: Any]] = [["type": "local", "tag": "system-dns"]]
        var endpoints: [[String: Any]] = []
        var rules: [[String: Any]] = []
        let available = Set(physicalInterfaces().map(\.id))
        let userID = Int(getuid())
        var routeTags: [Route: String] = [:]
        var wireguardTags: [String: String] = [:]
        var packetRules: [PacketRoutingRule] = []
        var relayUsers: [[String: String]] = []

        let sorted = apps.sorted(by: { $0.path.count > $1.path.count })
        var seen = Set<Route>()
        let routes = (sorted.map(\.route) + additionalRoutes).filter { seen.insert($0).inserted }
        let policies = try Route.policies(for: routes, includeProviders: true)
        let policyRoutes = routes.filter(\.needsNetworkPolicy)
        let policiesByRoute = Dictionary(uniqueKeysWithValues: zip(policyRoutes, policies))
        var zones: [(name: String, server: String)] = []
        var resolvers: [Route: String] = [:]
        for (index, route) in routes.enumerated() where route.supportsNetworkPolicy {
            let tag = "app-\(index)"
            let binding: String
            switch route.kind {
            case .direct: binding = route.target
            case .vpn: binding = "splitlane-vpn-service:" + route.target
            case .vpnApp:
                binding = "splitlane-vpn:" + vpnApplicationProviderIDs(bundleID: route.target).sorted().joined(separator: "|")
            default: binding = "splitlane-external:" + route.target
            }
            routeTags[route] = tag
            outbounds.append(["type": "direct", "tag": tag, "bind_interface": binding])
            let dnsTag = "dns-\(tag)"
            if let policy = policiesByRoute[route] {
                if policy.resolveNames {
                    dns.append(["type": "udp", "tag": dnsTag, "server": "127.0.0.1", "server_port": policy.port])
                }
                // Match host exceptions before app rules, including requests from the local proxy.
                let ips = policy.hosts.compactMap(NetworkPolicy.ip).map { $0 + ($0.contains(":") ? "/128" : "/32") }
                if !ips.isEmpty {
                    rules.append(["inbound": proxyTag, "ip_cidr": ips, "action": "route", "outbound": tag])
                }
                if !policy.domains.isEmpty {
                    rules.append(["inbound": proxyTag, "domain": policy.domains, "action": "resolve",
                                  "server": dnsTag, "disable_cache": true])
                    rules.append(["inbound": proxyTag, "domain": policy.domains, "action": "route", "outbound": tag])
                }
                zones += policy.zones.map { ($0, dnsTag) }
            } else if route.dns == nil {
                if route.kind == .direct {
                    dns.append(["type": "local", "tag": dnsTag, "bind_interface": route.target, "udp_fragment": true])
                } else {
                    // Preserve existing groups' encrypted DNS until the user selects a resolver.
                    dns.append(["type": "https", "tag": dnsTag, "server": "1.1.1.1", "detour": tag,
                                "tls": ["enabled": true, "server_name": "cloudflare-dns.com"]])
                }
            }
            resolvers[route] = route.dns == .system ? "system-dns" : dnsTag
        }
        // A more specific zone wins. Never re-resolve a protected name with an app's public resolver.
        let suffixes = zones.map(\.name)
        var earlier: [String] = []
        for zone in zones.sorted(by: { $0.name.count > $1.name.count }) {
            var match: [String: Any] = ["inbound": proxyTag, "domain_suffix": zone.name]
            if !earlier.isEmpty {
                match = ["type": "logical", "mode": "and", "rules": [match, ["domain_suffix": earlier, "invert": true]]]
            }
            match["action"] = "resolve"
            match["disable_cache"] = true
            match["server"] = zone.server
            rules.append(match)
            earlier.append(zone.name)
        }

        for app in sorted {
            let path = try canonicalAppBundlePath(for: app.path, name: app.name)
            let pattern = "^" + NSRegularExpression.escapedPattern(for: path) + "/"
            guard let routeIndex = routes.firstIndex(of: app.route) else {
                throw TunConfiguration.failure("Не удалось определить выход группы.")
            }
            var tag = "app-\(routeIndex)"
            let newRoute = routeTags[app.route] == nil
            if let existing = routeTags[app.route] {
                tag = existing
            } else if app.route.kind == .wireguard {
                guard let interface = app.route.interface, available.contains(interface) else {
                    throw TunConfiguration.failure("Выбранное подключение WireGuard недоступно.")
                }
                let file = URL(fileURLWithPath: app.route.target).resolvingSymlinksInPath()
                let key = file.path + "\n" + interface
                if let existing = wireguardTags[key] {
                    tag = existing
                } else {
                    let profile = try WireGuardProfile.read(file, tag: tag, interface: interface)
                    wireguardTags[key] = tag
                    endpoints.append(profile.endpoint)
                    dns.append(["type": "udp", "tag": "dns-\(tag)", "server": profile.dns, "detour": tag])
                }
                resolvers[app.route] = "dns-\(tag)"
            } else if app.route.kind == .amnezia {
                outbounds.append(["type": "http", "tag": tag, "server": "127.0.0.1", "server_port": 1,
                                  "bind_interface": "splitlane-amnezia"])
            } else {
                var outbound = try TunConfiguration.makeOutbound(for: app)
                outbound["tag"] = tag
                outbounds.append(outbound)
            }
            if newRoute && !app.route.supportsNetworkPolicy {
                if app.route.dns == .system { resolvers[app.route] = "system-dns" }
                if app.route.dns == .custom, let server = app.route.dnsServers?.first {
                    let custom = "custom-\(routeIndex)"
                    dns.append(["type": "tcp", "tag": custom, "server": server, "detour": tag])
                    resolvers[app.route] = custom
                }
            }
            routeTags[app.route] = tag
            if app.usesTUNInProxyMode {
                let relayID = UUID()
                let user = relayID.uuidString
                relayUsers.append(["username": user, "password": user])
                let existingInterface: String?
                switch app.route.kind {
                case .direct: existingInterface = app.route.target
                case .vpn: existingInterface = vpnInterface(profileID: app.route.target)
                case .vpnApp: existingInterface = vpnApplicationInterface(bundleID: app.route.target)
                default: existingInterface = nil
                }
                packetRules.append(PacketRoutingRule(path: path, blockUDP: app.blocksUDPInProxyMode,
                                                     relayID: relayID, existingInterface: existingInterface,
                                                     externalOwner: app.route.kind == .externalVPN ? app.route.target : nil))
                rules.append(["inbound": PacketRoutingConfiguration.relayTag, "auth_user": user,
                              "action": "route", "outbound": tag])
            } else if app.blocksUDPInProxyMode {
                packetRules.append(PacketRoutingRule(path: path, blockUDP: true, relayID: nil))
            }
            if let resolver = resolvers[app.route] {
                var match: [String: Any] = ["inbound": proxyTag, "process_path_regex": pattern, "user_id": userID]
                if !suffixes.isEmpty {
                    match = ["type": "logical", "mode": "and", "rules": [match, ["domain_suffix": suffixes, "invert": true]]]
                }
                match["action"] = "resolve"
                match["server"] = resolver
                if app.route.usesResolver { match["disable_cache"] = true }
                rules.append(match)
            }
            rules.append(["inbound": proxyTag, "process_path_regex": pattern, "user_id": userID,
                          "action": "route", "outbound": tag])
        }
        // Fail closed on the local system proxy when process attribution is missing or unresolved WebKit.
        rules.append(["type": "logical", "mode": "and", "rules": [
            ["inbound": proxyTag], ["process_path_regex": ".+", "invert": true]
        ], "action": "reject"])
        rules.append(["inbound": proxyTag, "user_id": userID,
                      "process_path_regex": webKitNetworkingPattern, "action": "reject"])

        var inbounds: [[String: Any]] = [["type": "mixed", "tag": proxyTag, "listen": "127.0.0.1", "listen_port": port]]
        if !relayUsers.isEmpty {
            inbounds.append(["type": "socks", "tag": PacketRoutingConfiguration.relayTag,
                             "listen": "127.0.0.1", "listen_port": PacketRoutingConfiguration.relayPort,
                             "users": relayUsers])
            rules.append(["inbound": PacketRoutingConfiguration.relayTag, "action": "reject"])
        }
        let config: [String: Any] = [
            "log": ["level": "warn", "timestamp": true],
            "inbounds": inbounds,
            "outbounds": outbounds,
            "endpoints": endpoints,
            "dns": ["servers": dns, "final": "system-dns"],
            "route": ["rules": rules, "final": "system", "default_domain_resolver": "system-dns"]
        ]
        return ProxyRoutingConfiguration(data: try JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]),
                                         packetRules: packetRules, policies: policies, hasApps: !apps.isEmpty)
    }
}
