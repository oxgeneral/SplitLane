import Darwin
import Foundation

// Only addresses read from the kernel are rendered in PF rules. The application
// manifest supplies bundle paths and an optional interface hint, never a tuple.
struct ConnectionTransition: Hashable {
    enum Transport { case tcp, udp }

    let transport: Transport
    let pid: pid_t
    let fd: Int32
    let generation: UInt64
    let family: String
    let local: String
    let localPort: UInt16
    let remote: String
    let remotePort: UInt16
    private(set) var keepInterface: String?

    private static let responsiblePID: (@convention(c) (pid_t) -> pid_t)? = {
        guard let symbol = dlsym(dlopen(nil, RTLD_LAZY), "responsibility_get_pid_responsible_for_pid") else { return nil }
        return unsafeBitCast(symbol, to: (@convention(c) (pid_t) -> pid_t).self)
    }()

    private static func path(_ pid: pid_t, owner: uid_t) -> String? {
        var bsd = proc_bsdshortinfo()
        guard pid > 1, proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &bsd, Int32(MemoryLayout.size(ofValue: bsd))) == MemoryLayout<proc_bsdshortinfo>.size,
              bsd.pbsi_uid == owner else { return nil }
        var buffer = [CChar](repeating: 0, count: 4096)
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return nil }
        return String(cString: buffer)
    }

    // Mirror the engine's WebKit attribution. An embedded helper in a different
    // app must never inherit the launching application's policy.
    static func match(path: String, responsiblePath: () -> String?, apps: [PacketRoutingRule]) -> PacketRoutingRule? {
        guard !path.contains(".appex/"), !path.contains(".systemextension/") else { return nil }
        let appPath = path.contains(".app/") ? path : (responsiblePath() ?? path)
        return apps.filter { appPath.hasPrefix($0.path + "/") }.max { $0.path.count < $1.path.count }
    }

    static func snapshot(owner: uid_t, apps: [PacketRoutingRule], addresses: [String]) throws -> [ConnectionTransition] {
        guard apps.contains(where: { $0.relayID != nil }) else { return [] }
        var pids = [pid_t](repeating: 0, count: 1024)
        var count = 0
        repeat {
            let capacity = Int32(pids.count * MemoryLayout<pid_t>.stride)
            let bytes = proc_listpids(UInt32(PROC_UID_ONLY), owner, &pids, capacity)
            guard bytes > 0, bytes <= capacity else { throw failure() }
            count = Int(bytes) / MemoryLayout<pid_t>.stride
            if count < pids.count - 1 { break }
            guard pids.count < 131072 else { throw failure() }
            pids += [pid_t](repeating: 0, count: pids.count)
        } while true
        var result: [ConnectionTransition] = []
        for pid in pids.prefix(count) {
            guard let executable = path(pid, owner: owner),
                  let rule = match(path: executable, responsiblePath: {
                      guard let parent = responsiblePID?(pid), parent != pid else { return nil }
                      return path(parent, owner: owner)
                  }, apps: apps), rule.relayID != nil else { continue }
            let size = MemoryLayout<proc_fdinfo>.stride
            let estimate = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nil, 0)
            guard estimate > 0 else {
                if errno == EPERM || errno == EACCES { throw failure() }
                continue
            }
            var fds = [proc_fdinfo](repeating: proc_fdinfo(), count: Int(estimate) / size + 64)
            let bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &fds, Int32(fds.count * size))
            guard bytes >= 0, Int(bytes) < fds.count * size else { throw failure() }
            if bytes == 0 && (errno == EPERM || errno == EACCES) { throw failure() }
            var listeners = Set<UInt16>()
            var connections: [ConnectionTransition] = []
            for entry in fds.prefix(Int(bytes) / size) where entry.proc_fdtype == PROX_FDTYPE_SOCKET {
                guard let socket = socketInfo(pid, entry.proc_fd) else { continue }
                if socket.soi_kind == SOCKINFO_TCP && socket.soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN {
                    listeners.insert(port(socket.soi_proto.pri_tcp.tcpsi_ini.insi_lport))
                } else if let flow = connection(socket, pid: pid, fd: entry.proc_fd, addresses: addresses, target: rule.existingInterface) {
                    connections.append(flow)
                }
            }
            guard path(pid, owner: owner) == executable else { continue }
            result += connections.filter { ($0.transport == .udp || !listeners.contains($0.localPort)) && $0.isLive }
        }
        return result.sorted { ($0.pid, $0.fd) < ($1.pid, $1.fd) }
    }

    private static func failure() -> NSError {
        NSError(domain: "SplitLane.Transition", code: 1, userInfo: [
            NSLocalizedDescriptionKey: "Не удалось проверить открытые соединения приложений. Правила не включены."
        ])
    }

    private static func socketInfo(_ pid: pid_t, _ fd: Int32) -> socket_info? {
        var info = socket_fdinfo()
        let size = Int32(MemoryLayout<socket_fdinfo>.size)
        guard proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, size) == size else { return nil }
        return info.psi
    }

    private static func port(_ n: Int32) -> UInt16 { UInt16(bigEndian: UInt16(truncatingIfNeeded: n)) }

    private static func endpoint(_ socket: socket_info) -> (Transport, in_sockinfo)? {
        if socket.soi_kind == SOCKINFO_IN && socket.soi_protocol == IPPROTO_UDP {
            return (.udp, socket.soi_proto.pri_in)
        }
        guard socket.soi_kind == SOCKINFO_TCP else { return nil }
        let tcp = socket.soi_proto.pri_tcp
        guard tcp.tcpsi_state == TSI_S_ESTABLISHED || tcp.tcpsi_state == TSI_S_SYN_SENT ||
              tcp.tcpsi_state == TSI_S__CLOSE_WAIT else { return nil }
        return (.tcp, tcp.tcpsi_ini)
    }

    var isLive: Bool {
        guard let socket = Self.socketInfo(pid, fd) else { return false }
        return matches(socket)
    }

    func matches(_ socket: socket_info) -> Bool {
        guard let (kind, ip) = Self.endpoint(socket) else { return false }
        let v4 = family == "inet"
        return kind == transport && ip.insi_gencnt == generation &&
            Self.port(ip.insi_lport) == localPort && Self.port(ip.insi_fport) == remotePort &&
            Self.address(ip.insi_laddr.ina_6, ipv4: v4) == local && Self.address(ip.insi_faddr.ina_6, ipv4: v4) == remote
    }

    mutating func validateInterface(_ addresses: [String]) {
        guard let name = keepInterface else { return }
        let suffix = " \(family) \(local)"
        if !addresses.contains(name + suffix) || addresses.contains(where: { $0.hasSuffix(suffix) && $0 != name + suffix }) {
            keepInterface = nil
        }
    }

    private static func excluded(_ raw: in6_addr, ipv4: Bool) -> Bool {
        withUnsafeBytes(of: raw) { bytes in
            if ipv4 {
                let v4 = bytes.suffix(4)
                return v4.allSatisfy { $0 == 0 } || v4.allSatisfy { $0 == 255 } || bytes[12] == 127 ||
                    (bytes[12] == 169 && bytes[13] == 254) || (224...239).contains(bytes[12])
            }
            return (bytes.prefix(15).allSatisfy { $0 == 0 } && bytes[15] <= 1) ||
                bytes[0] == 0xff || (bytes[0] == 0xfe && bytes[1] & 0xc0 == 0x80)
        }
    }

    private static func address(_ raw: in6_addr, ipv4: Bool) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return withUnsafeBytes(of: raw) { bytes in
            let p = bytes.baseAddress!.advanced(by: ipv4 ? 12 : 0)
            guard inet_ntop(ipv4 ? AF_INET : AF_INET6, p, &buffer, socklen_t(buffer.count)) != nil else { return nil }
            return String(cString: buffer)
        }
    }

    static func connection(_ socket: socket_info, pid: pid_t, fd: Int32, addresses: [String], target: String?) -> ConnectionTransition? {
        guard let (transport, ip) = endpoint(socket) else { return nil }
        let v4 = ip.insi_vflag & UInt8(INI_IPV4) != 0
        let family = v4 ? "inet" : "inet6"
        guard ip.insi_lport != 0, ip.insi_fport != 0,
              v4 || ip.insi_vflag & UInt8(INI_IPV6) != 0,
              !excluded(ip.insi_laddr.ina_6, ipv4: v4), !excluded(ip.insi_faddr.ina_6, ipv4: v4),
              let local = address(ip.insi_laddr.ina_6, ipv4: v4),
              let remote = address(ip.insi_faddr.ina_6, ipv4: v4),
              !addresses.contains(where: { $0.hasSuffix(" \(family) \(remote)") }) else { return nil }
        let allowPin = transport == .tcp && target?.range(of: #"^[a-zA-Z][a-zA-Z0-9]{0,14}\z"#, options: .regularExpression) != nil
        var flow = Self(transport: transport, pid: pid, fd: fd, generation: ip.insi_gencnt,
                        family: family, local: local, localPort: port(ip.insi_lport),
                        remote: remote, remotePort: port(ip.insi_fport), keepInterface: allowPin ? target : nil)
        flow.validateInterface(addresses)
        return flow
    }

    // The local TCP stack in the capture tunnel has no session for old data.
    // It rejects the segment via the same loopback path as ordinary TUN replies.
    // Never forward incoming payload from the old path while waiting for retry.
    func rules(redirect: String) -> String {
        let scope = keepInterface ?? "lo0"
        let src = "\(local) port = \(localPort)"
        let dst = "\(remote) port = \(remotePort)"
        if transport == .udp {
            // Keep the UDP socket. Deliver replies from the relay only, including
            // when the previous VPN peer continues sending on the old association.
            return "pass out quick on ! lo0 \(redirect) proto udp from \(src) to \(dst) tag splitlane_udp no state\n" +
                "block drop in quick on ! lo0 \(family) proto udp from \(dst) to \(src)\n"
        }
        return "pass out quick on ! \(scope) \(redirect) proto tcp from \(src) to \(dst) flags any no state label \"splitlane-old-out\"\n" +
            "block drop in quick on ! \(scope) \(family) proto tcp from \(dst) to \(src) flags /R label \"splitlane-old-in\"\n"
    }
}
