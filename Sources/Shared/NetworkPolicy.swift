import Darwin
import Foundation

enum GroupDNS: String, Codable, Hashable, Sendable {
    case system, connection, custom
}

/// Only this small subset of a group crosses the privilege boundary.
struct NetworkPolicy: Codable, Equatable, Sendable {
    enum Exit: String, Codable, Sendable { case direct, external, profile, provider }
    let exit: Exit
    let target: String
    let port: UInt16
    let servers: [String]
    let resolveNames: Bool
    let providers: [String]
    let hosts: [String]
    let zones: [String]

    var domains: [String] { hosts.filter { Self.ip($0) == nil } }
    var matchDomains: [String] { Array(Set(domains + zones)).sorted() }
    static let basePort: UInt16 = 39900

    static func ip(_ raw: String) -> String? {
        guard !raw.contains("\0"), !raw.contains("%") else { return nil }
        var address = in_addr(), address6 = in6_addr()
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_pton(AF_INET, raw, &address) == 1 {
            let number = UInt32(bigEndian: address.s_addr)
            guard number >> 24 != 0, number >> 24 != 127, number >> 24 < 224,
                  number >> 16 != 0xa9fe,
                  inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count)) != nil else { return nil }
        } else {
            guard inet_pton(AF_INET6, raw, &address6) == 1,
                  inet_ntop(AF_INET6, &address6, &buffer, socklen_t(buffer.count)) != nil else { return nil }
            let bytes = withUnsafeBytes(of: address6) { Array($0) }
            guard bytes[0] != 0xff, !(bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80),
                  bytes.prefix(10).contains(where: { $0 != 0 }) else { return nil }
        }
        return String(cString: buffer)
    }

    static func domain(_ raw: String) -> String? {
        let name = raw.lowercased()
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard name.utf8.count <= 253, labels.count > 1,
              labels.last?.utf8.contains(where: { (97...122).contains($0) }) == true,
              labels.allSatisfy({ label in
                  (1...63).contains(label.utf8.count) && label.first != "-" && label.last != "-" &&
                  label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
              }) else { return nil }
        return name
    }

    static func tokens(_ text: String, zones: Bool = false) -> [String] {
        text.split { $0.isWhitespace || $0 == "," || $0 == ";" }.map {
            var token = $0.lowercased()
            if token.hasSuffix(".") { token.removeLast() }
            if zones && token.hasPrefix("*.") { token.removeFirst(2) }
            return ip(token) ?? token
        }
    }

    static func validate(_ policies: [Self]) throws {
        guard policies.count <= 32 else { throw TunConfiguration.failure("Слишком много групп DNS.") }
        var assigned: [String: UInt16] = [:]
        for (index, policy) in policies.enumerated() {
            guard policy.port == basePort + UInt16(index), !policy.target.isEmpty, !policy.target.contains("\0"),
                  policy.hosts.count + policy.zones.count <= 128, policy.servers.count <= 8,
                  policy.resolveNames || policy.matchDomains.isEmpty,
                  policy.servers.allSatisfy({ ip($0) == $0 }),
                  policy.zones.allSatisfy({ domain($0) == $0 }),
                  policy.hosts.allSatisfy({ ip($0) == $0 || domain($0) == $0 }) else {
                throw TunConfiguration.failure("Проверь IP-адреса, полные доменные имена и DNS-серверы.")
            }
            switch policy.exit {
            case .direct:
                guard policy.target.range(of: #"^en[0-9]+\z"#, options: .regularExpression) != nil else {
                    throw TunConfiguration.failure("Выбери Wi-Fi или Ethernet.")
                }
            case .external:
                guard policy.target.hasPrefix("/") else { throw TunConfiguration.failure("Выбери службу внешнего VPN.") }
            case .profile, .provider: break
            }
            for item in Set(policy.hosts + policy.zones) {
                guard assigned.updateValue(policy.port, forKey: item) == nil else {
                    throw TunConfiguration.failure("Для \(item) уже выбран другой выход на этом Mac.")
                }
            }
        }
        for policy in policies {
            for domain in policy.domains {
                let owner = policies.flatMap { other in other.zones.map { ($0, other.port) } }
                    .filter { domain == $0.0 || domain.hasSuffix("." + $0.0) }
                    .max { $0.0.count < $1.0.count }
                if let owner, owner.1 != policy.port {
                    throw TunConfiguration.failure("Имя \(domain) входит в зону DNS другой группы.")
                }
            }
        }
    }
}
