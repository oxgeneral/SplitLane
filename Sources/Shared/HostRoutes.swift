import Darwin
import Foundation

struct HostRoute: Codable, Equatable, Sendable {
    let interface: String
    let gateway: String?
    var valid: Bool {
        guard interface.range(of: #"^(en|utun|tun|ppp|ipsec)[0-9]+\z"#, options: .regularExpression) != nil else { return false }
        if let gateway {
            return interface.hasPrefix("en") && (NetworkPolicy.ip(gateway) != nil ||
                (gateway.hasSuffix("%" + interface) && gateway.hasPrefix("fe80:") &&
                 IPv6Gateway.valid(gateway.components(separatedBy: "%")[0])))
        }
        return !interface.hasPrefix("en")
    }

    func arguments(_ operation: String, address: String) -> [String] {
        let hop = gateway.map { [$0, "-ifp", interface] } ?? ["-interface", interface]
        return ["-n", operation, address.contains(":") ? "-inet6" : "-inet", "-host", address] +
            hop + (operation == "add" ? ["-proto1", "-proto2"] : [])
    }

    private enum IPv6Gateway {
        static func valid(_ host: String) -> Bool {
            var address = in6_addr()
            return !host.contains("\0") && inet_pton(AF_INET6, host, &address) == 1
        }
    }
}

struct HostRouteTable {
    var hosts: [String: HostRoute] = [:]
    var tagged: Set<String> = []
    var gateways: [String: String] = [:]

    init(_ text: String) {
        for line in text.split(separator: "\n") {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count >= 4 else { continue }
            let (destination, hop, flags, name) = (fields[0], fields[1], fields[2], fields[3])
            if destination == "default", flags.contains("G"), name.hasPrefix("en") {
                gateways[name] = hop
            }
            guard flags.contains("H"), !flags.contains("I"), !flags.contains("W"),
                  let ip = NetworkPolicy.ip(destination) else { continue }
            hosts[ip] = HostRoute(interface: name, gateway: flags.contains("G") ? hop : nil)
            if flags.contains("1") && flags.contains("2") && flags.contains("S") { tagged.insert(ip) }
        }
    }

    func owns(_ ip: String, route: HostRoute) -> Bool { tagged.contains(ip) && hosts[ip] == route }
}

struct DestinationGuard: Equatable {
    let address: String
    let route: HostRoute?

    var block: String {
        let family = address.contains(":") ? "inet6" : "inet"
        return "block drop out quick \(family) from any to \(address) label \"splitlane-host\"\n"
    }

    var filter: String {
        guard let route, route.valid else { return block }
        let family = address.contains(":") ? "inet6" : "inet"
        return "block drop out quick on ! \(route.interface) \(family) from any to \(address) label \"splitlane-host\"\n" +
            "pass out quick on \(route.interface) \(family) from any to \(address) no state\n"
    }
}

/// The journal records our intent before each add. Both the route flags and
/// the exact interface/gateway must still agree before a delete is allowed.
struct ManagedHostRoutes {
    let journal: URL
    let command: ([String]) throws -> Void
    private(set) var owned: [String: HostRoute] = [:]

    init(journal: URL, command: @escaping ([String]) throws -> Void) {
        self.journal = journal
        self.command = command
    }

    private func save() throws {
        if owned.isEmpty {
            if FileManager.default.fileExists(atPath: journal.path) { try FileManager.default.removeItem(at: journal) }
        } else {
            try JSONEncoder().encode(owned).write(to: journal, options: .atomic)
        }
    }

    mutating func reconcile(_ desired: [String: HostRoute], current: [String: HostRouteTable]) throws -> Set<String> {
        var tables = current
        var ready = Set<String>()
        for (ip, previous) in owned {
            let family = ip.contains(":") ? "inet6" : "inet"
            if tables[family]?.owns(ip, route: previous) == true {
                if desired[ip] == previous { continue }
                try command(previous.arguments("delete", address: ip))
                tables[family]?.hosts[ip] = nil
            }
            owned[ip] = nil
            try save()
        }
        for (ip, route) in desired {
            let family = ip.contains(":") ? "inet6" : "inet"
            if let existing = tables[family]?.hosts[ip] {
                if existing == route { ready.insert(ip) }
                continue // Never change, claim or delete a pre-existing host route.
            }
            owned[ip] = route
            try save()
            do {
                try command(route.arguments("add", address: ip))
                ready.insert(ip)
            } catch {
                owned[ip] = nil
                try save()
            }
        }
        return ready
    }

    mutating func recover(current: [String: HostRouteTable]) throws {
        guard FileManager.default.fileExists(atPath: journal.path) else { return }
        owned = try JSONDecoder().decode([String: HostRoute].self, from: Data(contentsOf: journal))
        guard owned.allSatisfy({ NetworkPolicy.ip($0.key) == $0.key && $0.value.valid }) else {
            throw TunConfiguration.failure("Повреждён журнал маршрутов SplitLane.")
        }
        _ = try reconcile([:], current: current)
    }
}
