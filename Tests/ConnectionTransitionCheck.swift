import Darwin
import Foundation

extension Check {
    static func checkConnectionTransition() throws {
        let safari = PacketRoutingRule(path: "/Applications/Safari.app", blockUDP: false, relayID: UUID(), existingInterface: "en0")
        let nested = PacketRoutingRule(path: safari.path + "/Contents/Other.app", blockUDP: true, relayID: nil)
        let executable = safari.path + "/Contents/MacOS/Safari"
        func match(_ path: String) -> PacketRoutingRule? {
            ConnectionTransition.match(path: path, responsiblePath: { executable }, apps: [safari, nested])
        }
        precondition(match(executable) == safari)
        precondition(match("/System/WebKit.Networking.xpc/Contents/MacOS/WebKit") == safari)
        precondition(match(nested.path + "/Contents/helper") == nested)
        precondition(match("/Applications/Other.app/Contents/MacOS/helper") == nil)
        precondition(match(safari.path + "/Contents/PlugIns/VPN.appex/Contents/MacOS/VPN") == nil)
        let ignored = try ConnectionTransition.snapshot(owner: getuid(), apps: [nested], addresses: [])
        precondition(ignored.isEmpty)

        func socket(_ local: String, _ remote: String, udp: Bool = false) -> socket_info {
            var result = socket_info()
            var ip = in_sockinfo()
            ip.insi_gencnt = 17
            ip.insi_lport = Int32(UInt16(50101).bigEndian)
            ip.insi_fport = Int32(UInt16(443).bigEndian)
            if local.contains(":") {
                ip.insi_vflag = UInt8(INI_IPV6)
                precondition(inet_pton(AF_INET6, local, &ip.insi_laddr.ina_6) == 1)
                precondition(inet_pton(AF_INET6, remote, &ip.insi_faddr.ina_6) == 1)
            } else {
                ip.insi_vflag = UInt8(INI_IPV4)
                precondition(inet_pton(AF_INET, local, &ip.insi_laddr.ina_46.i46a_addr4) == 1)
                precondition(inet_pton(AF_INET, remote, &ip.insi_faddr.ina_46.i46a_addr4) == 1)
            }
            if udp {
                result.soi_kind = Int32(SOCKINFO_IN)
                result.soi_protocol = IPPROTO_UDP
                result.soi_proto.pri_in = ip
            } else {
                result.soi_kind = Int32(SOCKINFO_TCP)
                result.soi_proto.pri_tcp.tcpsi_state = Int32(TSI_S_ESTABLISHED)
                result.soi_proto.pri_tcp.tcpsi_ini = ip
            }
            return result
        }
        let addresses = ["en0 inet 192.0.2.1", "utun3 inet 192.0.2.2", "en0 inet6 2001:db8::1"]
        func flow(_ value: socket_info, _ target: String? = "en0") -> ConnectionTransition? {
            ConnectionTransition.connection(value, pid: 3, fd: 10, addresses: addresses, target: target)
        }
        let wifi = socket("192.0.2.1", "198.51.100.1")
        let vpn = socket("192.0.2.2", "198.51.100.1")
        let direct = flow(vpn)!
        let reverse = flow(wifi, "utun3")!
        let ipv6 = flow(socket("2001:db8::1", "2001:db8::2"), nil)!
        let udp = flow(socket("192.0.2.1", "198.51.100.1", udp: true))!
        precondition(direct.keepInterface == nil && reverse.keepInterface == nil && ipv6.keepInterface == nil)
        precondition(udp.keepInterface == nil && !udp.matches(wifi))
        precondition(direct.matches(vpn) && !direct.matches(wifi))
        precondition(direct.localPort == 50101 && direct.remotePort == 443)
        var changed = vpn
        changed.soi_proto.pri_tcp.tcpsi_ini.insi_gencnt += 1
        precondition(!direct.matches(changed))
        changed.soi_proto.pri_tcp.tcpsi_state = Int32(TSI_S_LISTEN)
        precondition(flow(changed) == nil)
        for host in ["127.0.0.1", "0.0.0.0", "169.254.1.1", "192.0.2.2", "224.0.0.251", "255.255.255.255"] {
            precondition(flow(socket("192.0.2.1", host)) == nil)
        }
        for host in ["::", "::1", "fe80::1", "febf::123", "ff02::1"] {
            precondition(flow(socket("2001:db8::1", host)) == nil)
        }
        var pinned = flow(vpn, "utun3")!
        precondition(pinned.keepInterface == "utun3" && flow(wifi)?.keepInterface == "en0")
        precondition(flow(wifi, "en0\npass all")?.keepInterface == nil)
        let filter = PacketRoutingConfiguration.filter(owner: 501, interface: "utun9", capturesTCP: true,
            bypassEndpoints: [PacketBypassEndpoint(family: "inet", proto: "tcp", address: "198.51.100.1", port: 443)],
            transitions: [reverse, ipv6, pinned, udp])
        precondition(filter.contains("on ! utun3 route-to (utun9 172.31.252.2) inet proto tcp from 192.0.2.2 port = 50101"))
        precondition(filter.contains("inet6 proto tcp from 2001:db8::1 port = 50101 to 2001:db8::2 port = 443 flags any no state"))
        precondition(filter.contains("block drop in quick on ! lo0 inet proto udp from 198.51.100.1 port = 443 to 192.0.2.1 port = 50101"))
        let old = filter.range(of: "splitlane-old-out")!.lowerBound
        precondition(filter.range(of: "pass out quick on utun9 inet proto tcp")!.lowerBound < old)
        precondition(old < filter.range(of: "from any to 198.51.100.1")!.lowerBound)
        try checkPacketFilterExpansion(filter)
        // The intermediate stop rules must still deliver TCP close events but
        // must never start another capture or block a new system connection.
        let shutdown = PacketRoutingConfiguration.shutdownFilter(interface: "utun9")
        let replies = shutdown.split(separator: "\n").filter { !$0.hasPrefix("table ") }
        precondition(replies.count == 2 && replies.allSatisfy {
            $0.hasPrefix("pass in quick on utun9 route-to (lo0 ") &&
            $0.contains("proto tcp from any to <splitlane_local_addresses> flags any no state")
        })
        precondition(shutdown.contains("lo0 127.0.0.1) inet ") && shutdown.contains("lo0 ::1) inet6 "))
        precondition(!shutdown.contains("pass out") && !shutdown.contains("block ") && !shutdown.contains("keep state"))
        try checkPacketFilterExpansion(shutdown)
        pinned.validateInterface(addresses + ["en1 inet 192.0.2.2"])
        precondition(pinned.keepInterface == nil)
        pinned = flow(wifi)!
        pinned.validateInterface([])
        precondition(pinned.keepInterface == nil)
        for (tunnel, enabled) in [(nil, true), ("utun9", false)] as [(String?, Bool)] {
            let disabled = PacketRoutingConfiguration.filter(owner: 501, interface: tunnel, capturesTCP: enabled, transitions: [direct, udp])
            precondition(!disabled.contains("50101"))
        }
    }
}
