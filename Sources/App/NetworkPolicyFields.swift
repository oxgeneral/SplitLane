import SwiftUI

struct NetworkPolicyFields: View {
    @Binding var route: Route

    var body: some View {
        if route.supportsNetworkPolicy {
            Section("Область действия") {
                Picker("Правила для адресов и DNS", selection: Binding(
                    get: { route.macWide == true },
                    set: { enabled in
                        route.macWide = enabled ? true : nil
                        if !enabled {
                            route.destinations = nil
                            route.dnsZones = nil
                        }
                    }
                )) {
                    Text("Только группа").tag(false)
                    Text("Весь Mac").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                if route.macWide == true {
                    TokenField(title: "Адреса", prompt: "IP или полные имена", values: $route.destinations)
                    TokenField(title: "Зоны DNS", prompt: "office.example.com", values: $route.dnsZones, zones: true)
                    Text("Указанные адреса и зоны действуют для всех приложений и служб. Маршрут обновится для каждого IP домена. Зона задаёт DNS для домена и поддоменов. Разделяй записи запятыми.")
                        .font(.caption).foregroundStyle(.secondary)
                    if route.dns == .system && route.hasDestinations {
                        Text("Для доменов и зон нужен DNS выбранного выхода или свои серверы.")
                            .font(.caption).foregroundStyle(.orange)
                    }
                } else {
                    Text("Системные маршруты и DNS останутся без изменений.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        Section("DNS группы") {
            Picker("Режим", selection: Binding(
                get: { route.dns },
                set: { value in
                    route.dns = value
                    if value != .custom { route.dnsServers = nil }
                }
            )) {
                if route.kind != .externalVPN {
                    Text(automaticTitle).tag(GroupDNS?.none)
                }
                Text("Системный").tag(Optional(GroupDNS.system))
                if route.supportsNetworkPolicy {
                    Text(route.kind == .direct ? "DNS выбранной сети" : "DNS выбранного VPN")
                        .tag(Optional(GroupDNS.connection))
                }
                Text("Свои серверы").tag(Optional(GroupDNS.custom))
            }
            if route.dns == .custom {
                TokenField(title: "Серверы", prompt: route.supportsNetworkPolicy ? "IP через запятую" : "Один IP, TCP",
                           values: $route.dnsServers)
            }
            Text("Для имён, которые разрешает прокси SplitLane. Системные запросы приложений обрабатывает macOS.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var automaticTitle: String {
        switch route.kind {
        case .vpn, .vpnApp: return "Cloudflare через VPN"
        case .wireguard: return "Из профиля WireGuard"
        default: return "Автоматически"
        }
    }
}

private struct TokenField: View {
    let title: String
    let prompt: String
    @Binding var values: [String]?
    var zones = false
    @State private var draft: String?

    var body: some View {
        TextField(title, text: Binding(
            get: { draft ?? values?.joined(separator: ", ") ?? "" },
            set: { text in
                draft = text
                let tokens = NetworkPolicy.tokens(text, zones: zones)
                values = tokens.isEmpty ? nil : tokens
            }
        ), prompt: Text(prompt), axis: .vertical)
        .lineLimit(1...4)
        .onChange(of: values) { _, next in
            if let draft, NetworkPolicy.tokens(draft, zones: zones) != next ?? [] { self.draft = nil }
        }
    }
}
