import SwiftUI

@main
struct FleetApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var app

    var body: some Scene {
        MenuBarExtra {
            MenuContent(fleet: app.fleet, showJoin: app.showJoin, showOffer: app.showOffer)
        } label: {
            Image(systemName: app.fleet.state?.connected == true ? "network" : "network.slash")
        }
    }
}

/// Owns the model and the join window (AppKit, so it opens at launch when this Mac isn't in a fleet yet).
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    let fleet = Fleet()
    private var joinWindow: NSWindow?
    private var offerWindow: NSWindow?

    func applicationDidFinishLaunching(_ notification: Notification) {
        if !fleet.enrolled { showJoin() }
    }

    func showJoin() {
        if joinWindow == nil {
            let host = NSHostingController(rootView: JoinView(fleet: fleet, close: { [weak self] in self?.joinWindow?.close() })
                .frame(width: 520, height: 600, alignment: .topLeading))
            // A fixed-size window: letting SwiftUI resize it while the checklist refreshes made
            // AppKit's constraint pass throw and crash the app.
            host.sizingOptions = []
            let w = NSWindow(contentViewController: host)
            w.setContentSize(NSSize(width: 520, height: 600))
            w.title = "Join a fleet"
            w.styleMask = [.titled, .closable]
            w.isReleasedWhenClosed = false
            joinWindow = w
        }
        joinWindow?.center()
        joinWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func showOffer() {
        if offerWindow == nil {
            let host = NSHostingController(rootView: OfferView(fleet: fleet, close: { [weak self] in self?.offerWindow?.close() })
                .frame(width: 560, height: 680, alignment: .topLeading))
            host.sizingOptions = [] // fixed size, as the join window, for the same reason
            let w = NSWindow(contentViewController: host)
            w.setContentSize(NSSize(width: 560, height: 680))
            w.title = "Offer slots"
            w.styleMask = [.titled, .closable]
            w.isReleasedWhenClosed = false
            offerWindow = w
        }
        offerWindow?.center()
        offerWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }
}

struct MenuContent: View {
    @ObservedObject var fleet: Fleet
    let showJoin: () -> Void
    let showOffer: () -> Void

    var body: some View {
        if fleet.enrolled {
            if let s = fleet.state {
                Text(s.label.isEmpty ? s.id : s.label)
                Text(s.connected ? "Connected · \(s.sessions) terminal session\(s.sessions == 1 ? "" : "s")" : "Reconnecting…")
                if let e = s.error, !s.connected { Text(e).lineLimit(2) }
                if let u = s.update_waiting { Text(u).lineLimit(2) }
                if let c = s.compute {
                    Text(computeLine(c))
                    if c.vm == "stopped" {
                        Button("Resume compute") { fleet.setCompute(paused: false) }
                    } else if c.vm == "running" {
                        Button("Pause compute") { fleet.setCompute(paused: true) }
                    }
                }
                if let o = s.offer { Text(offerLine(o)) }
                ForEach(fleet.heldLeases) { l in Text(leaseLine(l)) }
                if let s = fleet.setup {
                    Text(setupLine(s))
                    Button("Stop offload setup…") { confirmStopSetup() }
                }
            } else {
                Text(fleet.serviceStatus == .enabled ? "Starting…" : "Paused")
            }
            if fleet.serviceStatus == .requiresApproval {
                Button("Allow Fleet in Login Items…") { fleet.openLoginItems() }
            }
            Divider()
            Button("Open dashboard") { fleet.openDashboard() }
            Button("Offer slots…") { showOffer() }
            if let e = fleet.agentError { Text(e).lineLimit(3) }
            if fleet.pausing {
                Text("Pausing once the relay has seen every lease end")
                Button("Pause now") { fleet.pauseNow() }
                Button("Resume") { fleet.resume() }
            } else if fleet.serviceStatus == .enabled {
                Button(pauseTitle) { fleet.pause() }
            } else {
                Button("Resume") { fleet.resume() }
            }
            Divider()
            if let v = fleet.updating {
                Text("Updating to Fleet \(v)…")
            } else if let v = fleet.available {
                Button("Update to Fleet \(v)") { fleet.installUpdate(v) }
            } else {
                Button("Check for updates (Fleet \(Fleet.runningVersion))") { fleet.checkForUpdate(quiet: false) }
            }
            if let n = fleet.updateNote { Text(n).lineLimit(3) }
            Button("Leave fleet…") { confirmLeave() }
        } else {
            Text("Not in a fleet")
            Button("Join a fleet…") { showJoin() }
        }
        Divider()
        Button("Quit Fleet") { NSApp.terminate(nil) }
    }

    /// Pause ends every lease, so it says how many.
    private var pauseTitle: String {
        let n = fleet.heldLeases.count
        return n == 0 ? "Pause" : "Pause (ends \(n) lease\(n == 1 ? "" : "s") with notice)"
    }

    /// Each kind offered: lent, or not and why.
    private func offerLine(_ o: Fleet.Offer) -> String {
        let kinds = [("Linux", o.kinds.linux), ("macOS", o.kinds.macos)]
        return "Slots: " + kinds.compactMap { name, k in
            k.map { $0.available ? "\(name) lent" : "\(name) not lent, \($0.why_not ?? "by your rules")" }
        }.joined(separator: " · ")
    }

    private func leaseLine(_ l: Fleet.Lease) -> String {
        let kind = l.kind == "macos" ? "macOS" : "Linux"
        var line = "\(kind) lease for \(l.holder.label) (\(l.holder.consumer)) · \(age(since: l.granted_at))"
        if let end = l.ends_at {
            let left = max(0, Int((end.timeIntervalSinceNow / 60).rounded(.up)))
            line += " · ends in \(left) min"
        } else if l.state == "ending" {
            line += " · ending once the relay has told its holder"
        }
        return line
    }

    private func age(since d: Date) -> String {
        let m = max(0, Int(Date().timeIntervalSince(d) / 60))
        if m < 60 { return "\(m) min" }
        if m < 48 * 60 { return "\(m / 60) h \(m % 60) min" }
        return "\(m / (24 * 60)) days"
    }

    private func computeLine(_ c: Fleet.Compute) -> String {
        var parts = ["VM \(c.vm)"]
        if let b = c.boxes { parts.append("\(b) box\(b == 1 ? "" : "es")") }
        if let e = c.error, c.vm == "error" { parts.append(e) }
        return parts.joined(separator: " · ")
    }

    /// What offload setup is doing here, in the words the dashboard uses.
    private func setupLine(_ s: Fleet.Setup) -> String {
        let doing = ["waiting": "joining", "looking": "Claude is looking around", "setting-up": "Claude is setting up",
                     "checking": "Fleet is checking"][s.state ?? ""] ?? "running"
        var line = "Offload setup: \(doing)"
        if let since = s.since, since > .distantPast { line += " · \(age(since: since))" }
        return line
    }

    private func confirmStopSetup() {
        let a = NSAlert()
        a.messageText = "Stop offload setup on this Mac?"
        a.informativeText = "Claude stops at once, even if the relay can't be reached, and this setup won't go on here. Changes already made stay; the dashboard lists them. An admin can start setup again."
        a.addButton(withTitle: "Stop setup")
        a.addButton(withTitle: "Cancel")
        if a.runModal() == .alertFirstButtonReturn { fleet.stopSetup() }
    }

    private func confirmLeave() {
        let a = NSAlert()
        a.messageText = "Leave the fleet?"
        a.informativeText = "This Mac stops connecting and forgets its fleet key, and deletes the container VM if it has one. Also remove it on the fleet dashboard."
        a.addButton(withTitle: "Leave")
        a.addButton(withTitle: "Cancel")
        if a.runModal() == .alertFirstButtonReturn { fleet.leave() }
    }
}

struct JoinView: View {
    @ObservedObject var fleet: Fleet
    let close: () -> Void
    /// Off unless the person turns it on: the relay names the key, and it can run anything as this user.
    @State private var allowAdmin = false
    /// The person's choice; nil until they make one, so Join can't go ahead on a default.
    @State private var picked: Fleet.Mode?
    @State private var cpus = 4
    @State private var memoryGiB = 8
    @State private var diskGiB = 60

    private let maxCPUs = ProcessInfo.processInfo.activeProcessorCount
    private let maxMemoryGiB = Int(ProcessInfo.processInfo.physicalMemory >> 30)

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Add this Mac to the fleet").font(.title2.bold())
            Text("Fleet keeps a secure tunnel to this computer.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            switch fleet.join {
            case .idle, .failed:
                if let modes = fleet.modes {
                    // One mode: nothing to choose. Several: the person must pick one.
                    let mode = modes.count == 1 ? modes[0] : picked
                    if modes.count > 1 {
                        modeChoice(modes)
                    } else {
                        Text("Whoever adds this Mac with its code owns it, and decides who else can open terminals on it and share its screen.")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let mode, mode != .container {
                        checklist
                        Toggle("Let the fleet's admin key sign in over SSH", isOn: $allowAdmin)
                        Text("Whoever holds that key can run anything as you. The dashboard doesn't need it, and the fleet command can use a key or password this Mac already accepts.")
                            .font(.caption).foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    if let mode, mode != .native {
                        containerSettings
                    }
                    if case .failed(let msg) = fleet.join {
                        Text(msg).foregroundStyle(.red)
                    }
                    HStack {
                        if mode == nil {
                            Text("Choose how this Mac is used to continue.").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Join") {
                            guard let mode else { return }
                            fleet.startJoin(allowAdmin: allowAdmin, mode: mode, cpus: cpus, memoryGiB: memoryGiB, diskGiB: diskGiB)
                        }
                            .keyboardShortcut(.defaultAction)
                            .disabled(mode == nil)
                    }
                } else if let err = fleet.modesError {
                    Text(err).foregroundStyle(.red)
                    Button("Try again") { fleet.loadModes() }
                } else {
                    ProgressView("Asking \(host) what this fleet offers…")
                }
            case .starting:
                ProgressView("Asking \(host)…")
            case .code(let code):
                VStack(alignment: .center, spacing: 10) {
                    Text("Type this code on the fleet dashboard").font(.headline)
                    Text(code)
                        .font(.system(size: 44, weight: .bold, design: .monospaced))
                        .textSelection(.enabled)
                    Text("Whoever types it there owns this Mac in the fleet, so don't share it.").foregroundStyle(.secondary)
                    HStack {
                        Button("Open dashboard") { fleet.openDashboard() }
                        Button("Cancel") { fleet.cancelJoin() }
                    }
                    ProgressView().controlSize(.small)
                }
                .frame(maxWidth: .infinity)
            case .approved(let label):
                approved(label)
            }
        }
        .padding(24)
        .onAppear { if fleet.modes == nil { fleet.loadModes() } }
    }

    private var host: String { URL(string: fleet.relay)?.host ?? fleet.relay }

    /// The modes as large cards, nothing chosen at first: a choice that is easy to see and can't be
    /// skipped by accident.
    private func modeChoice(_ modes: [Fleet.Mode]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("How should this Mac be used?").font(.headline)
            ForEach(modes) { m in
                Button { picked = m } label: {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: picked == m ? "largecircle.fill.circle" : "circle")
                            .font(.title3)
                            .foregroundStyle(picked == m ? Color.accentColor : .secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(m.title).bold()
                            Text(m.detail).foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        Spacer(minLength: 0)
                    }
                    .padding(10)
                    .contentShape(Rectangle())
                    .background(RoundedRectangle(cornerRadius: 8)
                        .strokeBorder(picked == m ? Color.accentColor : Color.secondary.opacity(0.4), lineWidth: picked == m ? 2 : 1))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(picked == m ? .isSelected : [])
            }
        }
    }

    private var containerSettings: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("The fleet's agents server runs containers in a Linux VM on this Mac. The VM gets none of your files and can't reach your Mac or your network. You can pause it from the menu bar.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Stepper("VM CPUs: \(cpus)", value: $cpus, in: 1...max(1, maxCPUs))
            Stepper("VM memory: \(memoryGiB) GiB", value: $memoryGiB, in: 2...max(2, maxMemoryGiB / 2))
            Stepper("VM disk: up to \(diskGiB) GiB", value: $diskGiB, in: 20...500, step: 10)
        }
    }

    private var checklist: some View {
        VStack(alignment: .leading, spacing: 8) {
            row(ok: fleet.checks.remote_login, title: "Remote Login", why: "lets the fleet command-line tool sign in")
            row(ok: fleet.checks.screen_sharing, title: "Screen Sharing", why: "lets you share this screen from the dashboard")
            if !fleet.checks.remote_login || !fleet.checks.screen_sharing {
                Button("Open Sharing settings") { fleet.openSharingSettings() }
                Text("Turn them on in System Settings › General › Sharing. This updates by itself. You can also join without them and turn them on later.")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func row(ok: Bool, title: String, why: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Image(systemName: ok ? "checkmark.circle.fill" : "circle").foregroundStyle(ok ? .green : .secondary)
            Text(title).bold()
            Text(why).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func approved(_ label: String) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("\(label) is in the fleet.", systemImage: "checkmark.seal.fill").font(.headline).foregroundStyle(.green)
            switch fleet.serviceStatus {
            case .requiresApproval:
                Text("macOS needs your OK to keep Fleet running in the background.")
                Button("Open Login Items") { fleet.openLoginItems() }
            case .enabled:
                Text(fleet.state?.connected == true ? "Connected. It now shows on the dashboard." : "Connecting…")
            default:
                Text("Starting the background agent…")
            }
            HStack {
                Button("Open dashboard") { fleet.openDashboard() }
                Spacer()
                Button("Done") { close() }.keyboardShortcut(.defaultAction)
            }
        }
    }
}
