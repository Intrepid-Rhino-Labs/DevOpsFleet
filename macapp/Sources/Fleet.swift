import AppKit
import Foundation
import ServiceManagement

/// Everything the app knows about this Mac's place in the fleet. The bundled fleet-agent does the
/// real work (enrollment, the tunnel, terminals); the app shows it and registers the agent with launchd.
@MainActor
final class Fleet: ObservableObject {
    static let agentPlist = "dev.intrepidrhino.fleet-agent.plist"
    /// The fleet this build was made for (Info.plist's FleetRelay, from macapp/build.sh), or "" for a build
    /// made for none: such a copy learns its fleet from the join command (`--relay`).
    static var defaultRelay: String { Bundle.main.object(forInfoDictionaryKey: "FleetRelay") as? String ?? "" }

    struct State: Decodable {
        var id: String
        var label: String
        var dashboard: String
        var connected: Bool
        var since: Date
        var error: String?
        var sessions: Int
        var updated: Date
        var mode: String?
        var compute: Compute?
        var offer: Offer?
        var leases: [Lease]?
        /// Why a newer installed agent hasn't started yet: it waits until this Mac is idle.
        var update_waiting: String?
    }

    /// The slots this Mac lends now, by its owner's rules, as the agent reports them.
    struct Offer: Decodable {
        struct Kind: Decodable {
            var available: Bool
            var why_not: String?
        }
        struct Kinds: Decodable {
            var linux: Kind?
            var macos: Kind?
        }
        var kinds: Kinds
        var available: Bool
        var why_not: String?
    }

    /// One lease on this Mac's slots.
    struct Lease: Decodable, Identifiable {
        struct Holder: Decodable {
            var consumer: String
            var label: String
        }
        var id: String
        var kind: String
        var state: String
        var holder: Holder
        var granted_at: Date
        var ends_at: Date?
    }

    /// The leases this Mac holds; a lease it declined was never taken up.
    var heldLeases: [Lease] { (state?.leases ?? []).filter { $0.state != "declined" } }

    /// The container-mode VM, as the agent reports it.
    struct Compute: Decodable {
        var vm: String
        var error: String?
        var cpus: Int?
        var memory_gib: Int?
        var boxes: Int?
    }

    enum Mode: String, CaseIterable, Identifiable {
        case native, container, both
        var id: String { rawValue }
        var title: String {
            switch self {
            case .native: return "Terminal & screen"
            case .container: return "Agents' containers"
            case .both: return "Both"
            }
        }
        var detail: String {
            switch self {
            case .native: return "Whoever adds this Mac with its code owns it, and decides who else can open terminals on it and share its screen."
            case .container: return "The fleet's agents server runs containers in a Linux VM on this Mac. No terminal or screen access to the Mac itself."
            case .both: return "Terminals and screen sharing, and containers in a Linux VM."
            }
        }
    }

    struct Checks: Decodable, Sendable {
        var remote_login: Bool
        var screen_sharing: Bool
    }

    enum Join: Equatable {
        case idle
        case starting
        case code(String)
        case approved(String)
        case failed(String)
    }

    @Published var enrolled = false
    @Published var state: State?
    @Published var checks = Checks(remote_login: false, screen_sharing: false)
    @Published var join: Join = .idle
    /// The modes this fleet offers a joining Mac, from the relay's public GET /enroll; nil while asking.
    /// Container modes are offered only when the fleet has an agents server to use the VM.
    @Published var modes: [Mode]?
    @Published var modesError: String?
    @Published var serviceStatus: SMAppService.Status = .notRegistered
    @Published var relay: String

    /// Pause was asked for: slots are paused and the agent keeps running until the relay has seen
    /// every lease end. Kept in the defaults, so it survives a restart of the app.
    @Published var pausing = UserDefaults.standard.bool(forKey: "pausing") {
        didSet { UserDefaults.standard.set(pausing, forKey: "pausing") }
    }
    /// What went wrong the last time the app ran the agent or changed its login item, until the next
    /// such step succeeds.
    @Published var agentError: String?
    /// Offload setup running on this Mac, from "offload-setup.json", which only the agent writes.
    @Published var setup: Setup?

    struct Setup: Decodable {
        var run: String?
        var state: String?
        var since: Date?
    }

    private var timer: Timer?
    private var updateTimer: Timer?
    private var enrollProcess: Process?
    private let service = SMAppService.agent(plistName: Fleet.agentPlist)

    let supportDir: URL = {
        if let custom = ProcessInfo.processInfo.environment["FLEET_HOME"] { return URL(fileURLWithPath: custom) }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Fleet", isDirectory: true)
    }()

    var agentURL: URL { Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/fleet-agent") }

    init() {
        let args = ProcessInfo.processInfo.arguments
        if let i = args.firstIndex(of: "--relay"), i + 1 < args.count {
            relay = args[i + 1]
            UserDefaults.standard.set(relay, forKey: "relay")
        } else {
            relay = UserDefaults.standard.string(forKey: "relay") ?? Fleet.defaultRelay
        }
        refresh()
        // A moved or updated app needs its agent registered again (the plist points into the bundle).
        if enrolled, service.status == .enabled || service.status == .notFound { try? service.register() }
        timer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
        checkForUpdate(quiet: true)
        updateTimer = Timer.scheduledTimer(withTimeInterval: 6 * 3600, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.checkForUpdate(quiet: true) }
        }
    }

    func refresh() {
        relaunchIfReplaced()
        enrolled = FileManager.default.fileExists(atPath: supportDir.appendingPathComponent("config.json").path)
        serviceStatus = service.status
        if let data = try? Data(contentsOf: supportDir.appendingPathComponent("state.json")) {
            let d = JSONDecoder()
            d.dateDecodingStrategy = .custom { dec in
                let s = try dec.singleValueContainer().decode(String.self)
                return Fleet.parseDate(s) ?? .distantPast
            }
            state = try? d.decode(State.self, from: data)
        } else {
            state = nil
        }
        setup = nil
        if let data = try? Data(contentsOf: supportDir.appendingPathComponent("offload-setup.json")) {
            let d = JSONDecoder()
            d.dateDecodingStrategy = .custom { dec in
                let s = try dec.singleValueContainer().decode(String.self)
                return Fleet.parseDate(s) ?? .distantPast
            }
            if let s = try? d.decode(Setup.self, from: data), !(s.run ?? "").isEmpty { setup = s }
        }
        // A pause stops the agent only once it has drained: the relay has seen every lease end.
        if pausing {
            if serviceStatus != .enabled {
                pausing = false
            } else if let out = report(runAgent(["slots", "drain"]), "Checking the pause"),
                      let d = try? JSONDecoder().decode(Drain.self, from: out), d.drained {
                if stopAgent() { pausing = false }
            }
        }
        if !enrolled {
            // Off the main thread: the check waits up to a few seconds for ports that don't answer.
            let url = agentURL
            Task { [weak self] in
                let c = await Task.detached { () -> Checks? in
                    let ran = Fleet.run(url, ["check"])
                    guard ran.failure == nil else { return nil }
                    return try? JSONDecoder().decode(Checks.self, from: ran.out)
                }.value
                if let c { self?.checks = c }
            }
        }
    }

    nonisolated static func parseDate(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        // Go writes nanoseconds, which the formatter rejects: drop the fraction.
        let trimmed = s.replacingOccurrences(of: "\\.[0-9]+", with: "", options: .regularExpression)
        return f.date(from: trimmed)
    }

    /// One run of the agent: its stdout, and what it said went wrong when it didn't exit 0.
    struct Ran: Sendable {
        var out: Data
        var failure: String?
    }

    /// A pause's progress, from "fleet-agent slots drain".
    struct Drain: Decodable {
        var paused: Bool
        var drained: Bool
    }

    func runAgent(_ args: [String], input: Data? = nil) -> Ran { Fleet.run(agentURL, args, input: input) }

    nonisolated static func run(_ url: URL, _ args: [String], input: Data? = nil) -> Ran {
        let p = Process()
        p.executableURL = url
        p.arguments = args
        let stdin = Pipe(), out = Pipe(), errs = Pipe()
        p.standardInput = stdin
        p.standardOutput = out
        p.standardError = errs
        do { try p.run() } catch { return Ran(out: Data(), failure: error.localizedDescription) }
        if let input { stdin.fileHandleForWriting.write(input) }
        try? stdin.fileHandleForWriting.close()
        let data = out.fileHandleForReading.readDataToEndOfFile()
        let said = errs.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        if p.terminationStatus == 0 { return Ran(out: data, failure: nil) }
        let text = String(decoding: said, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
        let why = text.replacingOccurrences(of: "fleet-agent: ", with: "")
        return Ran(out: data, failure: why.isEmpty ? "fleet-agent exited with status \(p.terminationStatus)" : why)
    }

    /// The run's stdout, or nil after showing what went wrong in the menu as "<step>: <why>".
    @discardableResult
    func report(_ ran: Ran, _ step: String) -> Data? {
        if let f = ran.failure {
            agentError = "\(step): \(f)"
            return nil
        }
        agentError = nil
        return ran.out
    }

    /// Unregisters the agent from launchd; false, with the reason shown, when macOS refused.
    private func stopAgent() -> Bool {
        if service.status == .notRegistered || service.status == .notFound { return true }
        do {
            try service.unregister()
        } catch {
            agentError = "Stopping the agent: \(error.localizedDescription)"
            serviceStatus = service.status
            return false
        }
        serviceStatus = service.status
        return true
    }

    // MARK: offering slots

    /// The owner's offer settings, as the agent keeps them in its config.
    func loadOfferSettings() -> OfferSettings {
        guard let out = report(runAgent(["slots", "get"]), "Reading the slot settings"),
              let s = try? JSONDecoder().decode(OfferSettings.self, from: out) else { return OfferSettings() }
        return s
    }

    /// Saves the settings through the agent, which checks them; nil when saved, else why not.
    func saveOfferSettings(_ s: OfferSettings) -> String? {
        guard let data = try? JSONEncoder().encode(s) else { return "The settings couldn't be written." }
        return runAgent(["slots", "set"], input: data).failure
    }

    /// The wall that keeps Linux slot VMs off this Mac's networks, from "fleet-agent slots boundary".
    struct Boundary: Decodable {
        var in_force: Bool
        var why: String?
        var lima: String
        var version: String
    }

    func loadBoundary() -> Boundary? {
        let ran = runAgent(["slots", "boundary"])
        guard ran.failure == nil else { return nil }
        return try? JSONDecoder().decode(Boundary.self, from: ran.out)
    }

    /// Installs the wall with the owner's admin password: the agent fetches the pinned Lima, then the
    /// bundled fleet-slot-boundary.sh, sealed by the app's signature, installs it as root. Nil when
    /// installed, else why not.
    func installBoundary() -> String? {
        if let f = runAgent(["slots", "prepare"]).failure { return "Fetching Lima: \(f)" }
        guard let b = loadBoundary() else { return "The agent couldn't say where Lima is." }
        guard let script = Bundle.main.url(forResource: "fleet-slot-boundary", withExtension: "sh") else {
            return "This copy of Fleet has no installer for the wall."
        }
        func literal(_ s: String) -> String {
            "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        let command = "\"/bin/sh \" & quoted form of \(literal(script.path)) & \" install \" & quoted form of \(literal(b.lima)) & \" \" & quoted form of \(literal(b.version)) & \" \" & quoted form of \(literal(agentURL.path))"
        let ran = Fleet.run(URL(fileURLWithPath: "/usr/bin/osascript"), ["-e", "do shell script \(command) with administrator privileges"])
        if let f = ran.failure { return f.contains("-128") ? "Cancelled." : f }
        let now = loadBoundary()
        return now?.in_force == true ? nil : "Installed, but the wall isn't in force: \(now?.why ?? "the agent didn't say")"
    }

    // MARK: joining

    func loadModes() {
        modes = nil
        modesError = nil
        guard !relay.isEmpty else {
            modesError = "This copy of Fleet doesn't know which fleet to join. Run the join command from your fleet's Add a Mac page."
            return
        }
        guard let base = URL(string: relay), base.host != nil else {
            modesError = "The fleet address \(relay) isn't a web address."
            return
        }
        let url = base.appendingPathComponent("enroll")
        Task {
            do {
                let (data, response) = try await URLSession.shared.data(from: url)
                // A relay from before modes depended on the fleet answers 404: it has no agents server.
                if (response as? HTTPURLResponse)?.statusCode == 404 {
                    modes = [.native]
                    return
                }
                struct Offer: Decodable { var modes: [String] }
                let offered = try JSONDecoder().decode(Offer.self, from: data).modes.compactMap(Mode.init(rawValue:))
                modes = offered.isEmpty ? [.native] : offered
            } catch {
                modesError = "Couldn't reach \(base.host ?? relay)."
            }
        }
    }

    func startJoin(allowAdmin: Bool, mode: Mode = .native, cpus: Int = 0, memoryGiB: Int = 0, diskGiB: Int = 0) {
        guard enrollProcess == nil else { return }
        join = .starting
        let p = Process()
        p.executableURL = agentURL
        var args = ["enroll", "--relay", relay, "--mode", mode.rawValue]
        if allowAdmin && mode != .container { args.append("--allow-admin") }
        if mode != .native {
            args += ["--vm-cpus", String(cpus), "--vm-memory", String(memoryGiB), "--vm-disk", String(diskGiB)]
        }
        p.arguments = args
        let out = Pipe()
        p.standardOutput = out
        p.standardError = Pipe()
        out.fileHandleForReading.readabilityHandler = { [weak self] h in
            let chunk = h.availableData
            guard !chunk.isEmpty else { return }
            for line in String(decoding: chunk, as: UTF8.self).split(separator: "\n") {
                guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { continue }
                Task { @MainActor in self?.handle(event: obj) }
            }
        }
        p.terminationHandler = { [weak self] proc in
            Task { @MainActor in
                guard let self else { return }
                out.fileHandleForReading.readabilityHandler = nil
                self.enrollProcess = nil
                if proc.terminationStatus != 0, case .code = self.join { self.join = .failed("Joining stopped.") }
                if proc.terminationStatus != 0, self.join == .starting { self.join = .failed("Couldn't reach \(self.relay).") }
            }
        }
        do {
            try p.run()
            enrollProcess = p
        } catch {
            join = .failed(error.localizedDescription)
        }
    }

    func cancelJoin() {
        enrollProcess?.terminate()
        enrollProcess = nil
        join = .idle
    }

    private func handle(event: [String: Any]) {
        switch event["event"] as? String {
        case "code": join = .code(event["pairing_code"] as? String ?? "")
        case "approved":
            join = .approved(event["label"] as? String ?? "")
            startAgent()
        case "rejected": join = .failed("The request was rejected on the dashboard.")
        case "error": join = .failed(event["message"] as? String ?? "Something went wrong.")
        default: break
        }
    }

    // MARK: the background agent

    func startAgent() {
        do {
            try service.register()
        } catch {
            // Already registered is fine; anything else shows up as serviceStatus.
        }
        refresh()
    }

    /// Pause ends every lease. Slots pause first, and the agent stops only once the relay has seen
    /// every lease end after its notice, so no holder loses a lease as if the Mac went offline. Pause
    /// now stops the agent without waiting. Neither stops it unless the agent confirmed the pause.
    func pause() {
        guard report(runAgent(["slots", "pause"]), "Pausing slots") != nil else { return }
        pausing = true
        refresh()
    }

    func pauseNow() {
        guard report(runAgent(["slots", "pause"]), "Pausing slots") != nil else { return }
        if stopAgent() { pausing = false }
        refresh()
    }

    func resume() {
        report(runAgent(["slots", "resume"]), "Resuming slots")
        pausing = false
        startAgent()
    }

    func openLoginItems() { SMAppService.openSystemSettingsLoginItems() }

    /// Stops the container VM (it stays stopped until resumed), or lets the agent start it again.
    /// Stops offload setup on this Mac at once, even if the relay can't be reached. That run never goes
    /// on here; an admin can start a new one from the dashboard.
    func stopSetup() {
        report(runAgent(["offload", "stop"]), "Stopping offload setup")
        refresh()
    }

    func setCompute(paused: Bool) {
        let url = agentURL
        Task { [weak self] in
            let ran = await Task.detached { Fleet.run(url, ["compute", paused ? "pause" : "resume"]) }.value
            self?.report(ran, paused ? "Pausing compute" : "Resuming compute")
        }
    }

    func leave() {
        guard stopAgent() else { return }
        report(runAgent(["leave"]), "Leaving the fleet")
        join = .idle
        refresh()
    }

    func openDashboard() {
        guard let url = URL(string: state?.dashboard ?? relay), url.host != nil else { return }
        NSWorkspace.shared.open(url)
    }

    // MARK: updating Fleet

    /// The version of this running copy. An update replaces the bundle on disk under it.
    nonisolated static let runningVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"

    /// A newer Fleet the relay offers, from "fleet-agent update check"; nil when this one is current.
    @Published var available: String?
    /// The version being installed, while the agent installs it.
    @Published var updating: String?
    /// What the last check or install said, when there's something to say.
    @Published var updateNote: String?
    private var relaunching = false

    struct UpdateStatus: Decodable {
        var current: String
        var latest: String
        var newer: Bool
    }

    /// Asks the relay whether there's a newer Fleet. A quiet check (at launch and every few hours) says
    /// nothing when the relay can't be reached; one asked for from the menu says what happened.
    func checkForUpdate(quiet: Bool) {
        guard enrolled, updating == nil else { return }
        let url = agentURL
        Task { [weak self] in
            let ran = await Task.detached { Fleet.run(url, ["update", "check"]) }.value
            guard let self else { return }
            guard ran.failure == nil, let s = try? JSONDecoder().decode(UpdateStatus.self, from: ran.out) else {
                if !quiet { self.updateNote = "Checking for updates: \(ran.failure ?? "the agent didn't answer")" }
                return
            }
            self.available = s.newer ? s.latest : nil
            self.updateNote = quiet || s.newer ? nil : "Fleet \(s.current) is the latest."
        }
    }

    /// Installs version v through the agent, which checks it as join.sh does, then opens the new copy
    /// in the background and quits. The agent restarts on its own once this Mac is idle.
    func installUpdate(_ v: String) {
        guard updating == nil else { return }
        updating = v
        updateNote = nil
        let url = agentURL
        Task { [weak self] in
            let ran = await Task.detached { Fleet.run(url, ["update", "install", "--version", v]) }.value
            guard let self else { return }
            self.updating = nil
            if let f = ran.failure {
                self.updateNote = "Updating to \(v): \(f)"
                return
            }
            self.available = nil
            self.relaunch()
        }
    }

    /// An update from the dashboard replaces the bundle without this copy knowing: when the bundle on
    /// disk is another version than this one, open it and quit.
    private func relaunchIfReplaced() {
        guard !relaunching, updating == nil else { return }
        let plist = Bundle.main.bundleURL.appendingPathComponent("Contents/Info.plist")
        guard let d = NSDictionary(contentsOf: plist), let v = d["CFBundleShortVersionString"] as? String,
              v != Fleet.runningVersion else { return }
        relaunch()
    }

    /// Opens the copy on disk without bringing it forward, then quits this one.
    private func relaunch() {
        relaunching = true
        let c = NSWorkspace.OpenConfiguration()
        c.activates = false
        c.createsNewApplicationInstance = true
        c.addsToRecentItems = false
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: c) { _, error in
            Task { @MainActor [weak self] in
                if let error {
                    self?.updateNote = "The new Fleet is installed, but didn't open (\(error.localizedDescription)). Quit Fleet and open it again."
                    return // relaunching stays set: no retry every 3 seconds
                }
                NSApp.terminate(nil)
            }
        }
    }

    func openSharingSettings() {
        NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.Sharing-Settings.extension")!)
    }
}
