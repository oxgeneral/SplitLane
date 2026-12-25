import Darwin
import Foundation

/// A kernel control unit is one greater than the BSD utun suffix. Persist the
/// executable identity only, never the transient unit, PID, address or index.
struct ExternalTunnel: Equatable, Sendable, Identifiable {
    let id: String
    let interface: String
    var name: String { URL(fileURLWithPath: id).lastPathComponent }

    static func discover() -> [Self] {
        guard let output = try? runCommand("/usr/sbin/netstat", ["-anv", "-p", "kctl"]) else { return [] }
        return unique(in: output, addresses: PacketRoutingConfiguration.liveAddressSnapshot()) { pid in
            var path = [CChar](repeating: 0, count: 4096)
            guard proc_pidpath(pid, &path, UInt32(path.count)) > 0 else { return nil }
            return String(cString: path)
        }
    }

    static func unique(in output: String, addresses: [String], path: (pid_t) -> String?) -> [Self] {
        var usable = Set<String>(), excluded = Set<String>()
        for row in addresses {
            let fields = row.split(separator: " ")
            guard fields.count == 3, fields[0].hasPrefix("utun") else { continue }
            let name = String(fields[0]), ip = String(fields[2])
            if [PacketRoutingConfiguration.ipv4, PacketRoutingConfiguration.ipv6,
                TunConfiguration.ipv4Address, TunConfiguration.ipv6Address].contains(ip) {
                excluded.insert(name)
            } else if NetworkPolicy.ip(ip) != nil {
                usable.insert(name)
            }
        }
        var interfaces: [String: Set<String>] = [:]
        for line in output.split(separator: "\n") where line.hasSuffix("com.apple.net.utun_control") {
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 12, fields.first == "kctl",
                  let unit = UInt32(fields[fields.count - 3]), unit > 0,
                  let owner = fields.dropLast(3).last(where: { $0.contains(":") }),
                  let pid = pid_t(owner.split(separator: ":").last ?? ""), pid > 1,
                  let executable = path(pid), executable.hasPrefix("/") else { continue }
            interfaces[executable, default: []].insert("utun\(unit - 1)")
        }
        return interfaces.compactMap { executable, names in
            guard names.count == 1, let name = names.first, usable.contains(name),
                  !excluded.contains(name) else { return nil }
            return Self(id: executable, interface: name)
        }.sorted { $0.id < $1.id }
    }
}

struct ExternalBinding: Codable, Equatable {
    let owner: String
    let interface: String
    let index: UInt32
    let source: String
    static let filename = "external-bindings.json"
}

extension ExternalTunnel {
    /// Some versions of macOS filter netstat for GUI applications. A
    /// privileged helper can instead inspect the control descriptors of
    /// just the configured executables. No application sockets are redirected.
    static func verified(owners: Set<String>) -> [Self] {
        guard !owners.isEmpty else { return [] }
        let bytes = proc_listpids(UInt32(PROC_ALL_PIDS), 0, nil, 0)
        guard bytes > 0 else { return [] }
        var pids = [pid_t](repeating: 0, count: Int(bytes) / MemoryLayout<pid_t>.stride + 256)
        let size = Int32(pids.count * MemoryLayout<pid_t>.stride)
        let count = proc_listpids(UInt32(PROC_ALL_PIDS), 0, &pids, size)
        guard count > 0, count < size else { return [] }
        var matches: [String: Set<String>] = [:]
        var buffer = [CChar](repeating: 0, count: 4096)
        for pid in pids.prefix(Int(count) / MemoryLayout<pid_t>.stride) where pid > 1 {
            guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { continue }
            let owner = String(cString: buffer)
            guard owners.contains(owner) else { continue }
            let bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard bytes > 0 else { continue }
            let stride = MemoryLayout<proc_fdinfo>.stride
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(bytes) / stride + 32)
            let capacity = Int32(fds.count * stride)
            let actual = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, capacity)
            guard actual > 0, actual < capacity else { return [] }
            for fd in fds.prefix(Int(actual) / stride) where fd.proc_fdtype == PROX_FDTYPE_SOCKET {
                var socket = socket_fdinfo()
                let size = Int32(MemoryLayout<socket_fdinfo>.size)
                guard proc_pidfdinfo(pid, fd.proc_fd, PROC_PIDFDSOCKETINFO, &socket, size) == size,
                      socket.psi.soi_kind == SOCKINFO_KERN_CTL else { continue }
                var control = socket.psi.soi_proto.pri_kern_ctl
                let name = withUnsafeBytes(of: &control.kcsi_name) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
                guard name == "com.apple.net.utun_control", control.kcsi_unit > 0,
                      proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0,
                      String(cString: buffer) == owner else { continue }
                matches[owner, default: []].insert("utun\(control.kcsi_unit - 1)")
            }
        }
        let excluded = DefaultNetwork.splitLaneCaptureInterfaces()
        return matches.compactMap { owner, names in
            guard names.count == 1, let name = names.first, !excluded.contains(name) else { return nil }
            return Self(id: owner, interface: name)
        }
    }

    static func choices() -> [Self] {
        var result = discover()
        // The executable is only a candidate until the privileged lookup
        // confirms an active control socket for precisely this path.
        let continent = "/usr/local/share/cts/bin/ctsd"
        if !result.contains(where: { $0.id == continent }), FileManager.default.isExecutableFile(atPath: continent) {
            result.append(Self(id: continent, interface: ""))
        }
        return result
    }
}
