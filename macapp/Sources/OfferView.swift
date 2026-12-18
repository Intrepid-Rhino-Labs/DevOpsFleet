import SwiftUI

/// The owner's offer settings, in the agent's config shape (`fleet-agent slots get` and `set`).
/// A kind left nil isn't offered.
struct OfferSettings: Codable {
    struct Hours: Codable, Identifiable {
        var id = UUID()
        var days: [String]
        var from: String
        var to: String
        enum CodingKeys: String, CodingKey { case days, from, to }
    }

    struct Rules: Codable {
        var on_power = false
        var hours: [Hours]?
        var when_idle_min: Int?

        var hoursList: [Hours] {
            get { hours ?? [] }
            set { hours = newValue.isEmpty ? nil : newValue }
        }
    }

    struct Linux: Codable {
        var max_cpus: Int
        var max_memory_gib: Int
        var max_disk_gib: Int
        var max_count: Int
        var rules = Rules()
    }

    struct MacOS: Codable {
        var max_count: Int
        var rules = Rules()
    }

    var linux: Linux?
    var macos: MacOS?
}

private let days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
private let dayLetters = ["M", "T", "W", "T", "F", "S", "S"]

/// The "Offer slots" window: which kinds this Mac lends, how much, and when.
struct OfferView: View {
    @ObservedObject var fleet: Fleet
    let close: () -> Void
    @State private var settings = OfferSettings()
    @State private var message: String?
    @State private var failed = false
    @State private var boundary: Fleet.Boundary?
    @State private var installing = false

    private let cores = ProcessInfo.processInfo.activeProcessorCount
    private let memoryGiB = Int(ProcessInfo.processInfo.physicalMemory >> 30)

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Offer slots").font(.title2.bold())
            Text("Other services in the fleet can lease a slot on this Mac: a Linux VM, or a macOS guest. Each kind is lent only by the rules you set here. When a rule stops lending, each lease gets five minutes' notice, then ends.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    linux
                    Divider()
                    macos
                }
                .padding(.vertical, 4)
            }
            if let message {
                Label(message, systemImage: failed ? "xmark.circle" : "checkmark.circle")
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Close") { close() }
                Button("Save") {
                    message = fleet.saveOfferSettings(settings)
                    failed = message != nil
                    if message == nil { message = "Saved. The agent lends by these settings within 15 seconds." }
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .onAppear {
            settings = fleet.loadOfferSettings()
            boundary = fleet.loadBoundary()
        }
    }

    private var linux: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle("Lend Linux slots", isOn: Binding(
                get: { settings.linux != nil },
                set: { on in
                    settings.linux = on ? OfferSettings.Linux(max_cpus: max(1, cores / 2), max_memory_gib: max(1, memoryGiB / 2),
                                                             max_disk_gib: 100, max_count: 2) : nil
                }
            )).bold()
            if settings.linux != nil {
                let l = Binding(get: { settings.linux! }, set: { settings.linux = $0 })
                Text("A fresh VM per lease, removed when it ends. These cap all of them together.")
                    .font(.caption).foregroundStyle(.secondary)
                Stepper("CPUs: \(l.wrappedValue.max_cpus)", value: l.max_cpus, in: 1...max(1, cores))
                Stepper("Memory: \(l.wrappedValue.max_memory_gib) GiB", value: l.max_memory_gib, in: 1...max(1, memoryGiB))
                Stepper("Disk: \(l.wrappedValue.max_disk_gib) GiB", value: l.max_disk_gib, in: 10...2000, step: 10)
                Stepper("At most \(l.wrappedValue.max_count) at once", value: l.max_count, in: 1...16)
                RulesEditor(rules: l.rules)
                wall
            }
        }
    }

    /// Whether the wall that keeps Linux slots off this Mac's network is in force, and its installer.
    private var wall: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Network wall").font(.subheadline.bold()).padding(.top, 4)
            if let b = boundary, b.in_force {
                Label("In force: Linux slots reach the internet, never this Mac's network. They can still reach services on this Mac itself, so lend them only to people you trust with those.", systemImage: "checkmark.circle")
            } else {
                Text("Linux slots are lent only behind a wall that keeps them off this Mac's network. It can't keep them from services on this Mac itself. Installing it asks for an administrator's password once.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if let why = boundary?.why {
                    Label(why, systemImage: "xmark.circle").font(.caption).fixedSize(horizontal: false, vertical: true)
                }
                Button(installing ? "Installing..." : "Install the network wall") {
                    installing = true
                    message = fleet.installBoundary()
                    failed = message != nil
                    if message == nil { message = "The network wall is in force." }
                    boundary = fleet.loadBoundary()
                    installing = false
                }
                .disabled(installing)
            }
        }
    }

    private var macos: some View {
        VStack(alignment: .leading, spacing: 6) {
            #if arch(arm64)
            Toggle("Lend macOS slots", isOn: Binding(
                get: { settings.macos != nil },
                set: { on in settings.macos = on ? OfferSettings.MacOS(max_count: 1) : nil }
            )).bold()
            if settings.macos != nil {
                let m = Binding(get: { settings.macos! }, set: { settings.macos = $0 })
                Stepper("At most \(m.wrappedValue.max_count) at once", value: m.max_count, in: 1...2)
                Text("Each lease is a macOS guest VM, made fresh and deleted when it ends. macOS allows two guests per Mac, and Fleet lends them only to your own team.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                RulesEditor(rules: m.rules)
            }
            #else
            Text("macOS slots").bold()
            Text("macOS slots need Apple silicon. This Mac lends Linux slots only.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            #endif
        }
    }
}

/// When a kind is lent. Every rule that is on must hold.
struct RulesEditor: View {
    @Binding var rules: OfferSettings.Rules

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Lend only").font(.subheadline.bold()).padding(.top, 4)
            Toggle("while on the power adapter", isOn: $rules.on_power)
            HStack {
                Toggle("when nobody has used this Mac for", isOn: Binding(
                    get: { rules.when_idle_min != nil },
                    set: { rules.when_idle_min = $0 ? 15 : nil }
                ))
                if let idle = rules.when_idle_min {
                    Stepper("\(idle) min", value: Binding(get: { idle }, set: { rules.when_idle_min = $0 }), in: 5...240, step: 5)
                        .fixedSize()
                }
            }
            Toggle("during these hours", isOn: Binding(
                get: { !rules.hoursList.isEmpty },
                set: { rules.hoursList = $0 ? [OfferSettings.Hours(days: days, from: "22:00", to: "07:00")] : [] }
            ))
            ForEach($rules.hoursList) { $h in
                HStack(spacing: 4) {
                    ForEach(days.indices, id: \.self) { i in
                        let on = h.days.contains(days[i])
                        Button(dayLetters[i]) {
                            h.days = on ? h.days.filter { $0 != days[i] } : days.filter { h.days.contains($0) || $0 == days[i] }
                        }
                        .buttonStyle(.bordered)
                        .fontWeight(on ? .bold : .regular)
                        .foregroundStyle(on ? .primary : .secondary)
                        .accessibilityAddTraits(on ? .isSelected : [])
                    }
                    TimeField(text: $h.from)
                    Text("to")
                    TimeField(text: $h.to)
                    Button {
                        rules.hoursList.removeAll { $0.id == h.id }
                    } label: { Image(systemName: "minus.circle") }
                    .buttonStyle(.borderless)
                    .accessibilityLabel("Remove these hours")
                }
            }
            if !rules.hoursList.isEmpty {
                Button("Add hours") { rules.hoursList.append(OfferSettings.Hours(days: Array(days[0...4]), from: "09:00", to: "17:00")) }
                Text("Times are this Mac's. Hours that end before they start run past midnight.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

/// An HH:MM time, picked on a 24-hour clock.
struct TimeField: View {
    @Binding var text: String

    var body: some View {
        DatePicker("", selection: Binding(get: { date }, set: { text = TimeField.format.string(from: $0) }),
                   displayedComponents: .hourAndMinute)
            .labelsHidden()
            .environment(\.locale, Locale(identifier: "en_GB"))
    }

    private var date: Date { TimeField.format.date(from: text) ?? TimeField.format.date(from: "00:00")! }

    private static let format: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm"
        return f
    }()
}
