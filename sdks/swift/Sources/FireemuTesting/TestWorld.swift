import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public struct Endpoint: Sendable, Equatable {
    public let host: String
    public let port: Int
    public let url: String

    public init(host: String, port: Int, url: String) {
        self.host = host
        self.port = port
        self.url = url
    }
}

public struct TestWorldOptions: Sendable {
    public var binaryPath: String?
    public var projectId: String
    public var services: [String]
    public var configPath: String?
    public var firebaseJson: String?
    public var noConfigDiscovery: Bool
    public var importDir: String?
    public var clockStart: String?
    public var profile: String?
    public var ui: Bool
    public var startupTimeoutSeconds: TimeInterval
    public var requestTimeoutSeconds: TimeInterval
    public var extraArgs: [String]
    public var workDir: String?

    public init(
        binaryPath: String? = nil,
        projectId: String = "demo-fireemu",
        services: [String] = ["auth", "firestore", "storage"],
        configPath: String? = nil,
        firebaseJson: String? = nil,
        noConfigDiscovery: Bool = false,
        importDir: String? = nil,
        clockStart: String? = nil,
        profile: String? = nil,
        ui: Bool = false,
        startupTimeoutSeconds: TimeInterval = 30,
        requestTimeoutSeconds: TimeInterval = 80,
        extraArgs: [String] = [],
        workDir: String? = nil
    ) {
        self.binaryPath = binaryPath
        self.projectId = projectId
        self.services = services
        self.configPath = configPath
        self.firebaseJson = firebaseJson
        self.noConfigDiscovery = noConfigDiscovery
        self.importDir = importDir
        self.clockStart = clockStart
        self.profile = profile
        self.ui = ui
        self.startupTimeoutSeconds = startupTimeoutSeconds
        self.requestTimeoutSeconds = requestTimeoutSeconds
        self.extraArgs = extraArgs
        self.workDir = workDir
    }
}

public enum TestWorldError: Error, LocalizedError {
    case binaryNotFound(String)
    case startupFailed(String)
    case startupTimedOut
    case disposed
    case invalidArgument(String)
    case controlFailed(Int, String)
    case baselineUnavailable(String)

    public var errorDescription: String? {
        switch self {
        case .binaryNotFound(let msg): return msg
        case .startupFailed(let msg): return msg
        case .startupTimedOut: return "fireemu test world startup timed out"
        case .disposed: return "TestWorld is disposed"
        case .invalidArgument(let msg): return msg
        case .controlFailed(let code, let body): return "fireemu control failed (\(code)): \(body)"
        case .baselineUnavailable(let msg): return msg
        }
    }
}

private func decodeControl(_ data: Data) -> [String: Any] {
    if data.isEmpty { return [:] }
    return ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
}

private let segmentCharacters = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-")

func controlPathSegment(_ value: String) -> String {
    if value == "." || value == ".." { return String(repeating: "%2E", count: value.count) }
    return value.addingPercentEncoding(withAllowedCharacters: segmentCharacters)!
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

private let diagnosticLock = NSLock()

struct DiagnosticLine {
    private(set) var pending = Data()

    var matches: Bool {
        pending.starts(with: "warning:".utf8) || pending.starts(with: "note:".utf8)
    }

    mutating func append(_ bytes: Data) {
        let head = bytes.prefix(max(0, 8 - pending.count))
        pending.append(head)
        guard matches else { return }
        pending.append(bytes.dropFirst(head.count).prefix(131072 - pending.count))
    }

    mutating func forward() {
        if matches {
            pending.append(10)
            diagnosticLock.lock()
            try? FileHandle.standardError.write(contentsOf: pending)
            diagnosticLock.unlock()
        }
        pending.removeAll(keepingCapacity: false)
    }
}

private func drainDiagnostics(_ input: FileHandle, log: FileHandle) {
    defer {
        try? input.close()
        try? log.close()
    }
    var line = DiagnosticLine()
    while true {
        let chunk = input.availableData
        if chunk.isEmpty { break }
        try? log.write(contentsOf: chunk)
        var start = chunk.startIndex
        for index in chunk.indices where chunk[index] == 10 {
            line.append(chunk[start..<index])
            line.forward()
            start = index + 1
        }
        line.append(chunk[start...])
    }
    line.forward()
}

/// Isolated Fireemu daemon managed via `--ready-file` and `--owner-stdin`.
public final class TestWorld: @unchecked Sendable {
    private static let baselineSnapshot = "__fireemu_baseline__"
    private static let endpointEnvMap: [String: String] = [
        "firestore": "FIRESTORE_EMULATOR_HOST",
        "auth": "FIREBASE_AUTH_EMULATOR_HOST",
        "storage": "FIREBASE_STORAGE_EMULATOR_HOST",
        "functions": "FIREEMU_FUNCTIONS_HOST",
        "eventarc": "CLOUD_EVENTARC_EMULATOR_HOST",
        "tasks": "CLOUD_TASKS_EMULATOR_HOST",
        "pubsub": "PUBSUB_EMULATOR_HOST",
        "database": "FIREBASE_DATABASE_EMULATOR_HOST",
        "appcheck": "FIREEMU_APP_CHECK_EMULATOR_HOST",
        "hub": "FIREBASE_EMULATOR_HUB",
        "logging": "FIREBASE_LOGGING_EMULATOR_HOST",
    ]

    public let projectId: String
    public private(set) var endpoints: [String: Endpoint] = [:]
    /// Dedicated read-only listener, when configured.
    public private(set) var assertHost: String?
    public var assertAddress: Endpoint? { assertHost.map(Self.parseEndpoint) }
    /// Per-call read-only headers for this world's main Firestore emulator only.
    public private(set) var assertHeaders: [String: String]?
    public private(set) var environment: [String: String] = [:]
    public private(set) var uiUrl: String?
    public private(set) var hostingUrl: String?

    private let stateLock = NSLock()
    private let tempDir: URL
    private let stderrDone = DispatchGroup()
    private let process: Process
    private let stdinPipe: Pipe
    private let session: URLSession
    private let requestTimeout: TimeInterval
    private var controlBaseURL: URL
    private var controlToken: String
    private var closed = false
    private var hasBaseline = false
    private var baselineError: Error?
    private var checkpointSeq = 0

    public init(options: TestWorldOptions = TestWorldOptions()) async throws {
        let binPath = try Self.resolveBinary(options.binaryPath)
        self.projectId = options.projectId
        self.requestTimeout = options.requestTimeoutSeconds
        self.tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fireemu-swift-world-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let readyFile = tempDir.appendingPathComponent("ready.json")
        let stderrFile = tempDir.appendingPathComponent("daemon.stderr.log")
        FileManager.default.createFile(atPath: stderrFile.path, contents: nil)
        let stderrHandle = try FileHandle(forWritingTo: stderrFile)

        var args = [
            "up",
            "--project", options.projectId,
            "--only", options.services.joined(separator: ","),
            "--ready-file", readyFile.path,
            "--owner-stdin",
            "--log-verbosity", "quiet",
            "--firestore-port", "0",
            "--http-port", "0",
            "--storage-port", "0",
            "--functions-port", "0",
            "--eventarc-port", "0",
            "--tasks-port", "0",
            "--pubsub-port", "0",
            "--database-port", "0",
            "--logging-port", "0",
            "--hub-port", "0",
            "--ui-port", options.ui ? "auto" : "0",
        ]
        if let cfg = options.configPath { args.append(contentsOf: ["--config", cfg]) }
        if let fb = options.firebaseJson { args.append(contentsOf: ["--firebase-json", fb]) }
        if options.noConfigDiscovery { args.append("--no-config-discovery") }
        if let imp = options.importDir { args.append(contentsOf: ["--import", imp]) }
        if let cs = options.clockStart, !cs.isEmpty { args.append(contentsOf: ["--clock-start", cs]) }
        if let profile = options.profile, !profile.isEmpty { args.append(contentsOf: ["--profile", profile]) }
        if options.services.contains("hosting") { args.append(contentsOf: ["--hosting-port", "0"]) }
        args.append(contentsOf: options.extraArgs)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: binPath)
        proc.arguments = args
        if let wd = options.workDir {
            proc.currentDirectoryURL = URL(fileURLWithPath: wd)
        }
        let pipe = Pipe()
        proc.standardInput = pipe
        proc.standardOutput = FileHandle.nullDevice
        let diagnostics = Pipe()
        proc.standardError = diagnostics

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = options.requestTimeoutSeconds
        self.session = URLSession(configuration: config, delegate: NoRedirectDelegate(), delegateQueue: nil)
        self.process = proc
        self.stdinPipe = pipe
        self.controlBaseURL = URL(string: "http://127.0.0.1")!
        self.controlToken = ""

        do {
            do {
                try proc.run()
            } catch {
                try? diagnostics.fileHandleForWriting.close()
                try? diagnostics.fileHandleForReading.close()
                try? stderrHandle.close()
                throw error
            }
            try? diagnostics.fileHandleForWriting.close()
            stderrDone.enter()
            Thread.detachNewThread { [stderrDone] in
                defer { stderrDone.leave() }
                drainDiagnostics(diagnostics.fileHandleForReading, log: stderrHandle)
            }
            let desc = try Self.waitForReady(
                process: proc,
                readyFile: readyFile,
                stderrFile: stderrFile,
                stderrDone: { self.waitForDiagnostics() },
                timeout: options.startupTimeoutSeconds
            )
            guard let controlUrlStr = desc["controlUrl"] as? String,
                  let parsedControl = URL(string: controlUrlStr.trimmingCharacters(in: CharacterSet(charactersIn: "/"))),
                  let token = desc["controlToken"] as? String else {
                throw TestWorldError.startupFailed("invalid readiness descriptor")
            }
            self.controlBaseURL = parsedControl
            self.controlToken = token
            self.assertHost = desc["firestoreAssertHost"] as? String
            self.assertHeaders = (desc["assertionToken"] as? String).map { ["x-fireemu-assertion-token": $0] }
            self.uiUrl = desc["uiUrl"] as? String
            self.hostingUrl = desc["hostingUrl"] as? String
            self.environment = (desc["environment"] as? [String: String]) ?? [:]
            self.endpoints = Self.decodeEndpoints(controlUrl: controlUrlStr, hostingUrl: self.hostingUrl, env: self.environment)

            _ = try await control(method: "GET", path: "/health/ready")
            do {
                _ = try await control(method: "POST", path: "/v1/sessions/default/snapshots", body: ["name": Self.baselineSnapshot])
                self.hasBaseline = true
            } catch {
                self.hasBaseline = false
                self.baselineError = error
            }
        } catch {
            dispose()
            throw error
        }
    }

    deinit {
        dispose()
    }

    static func resolveBinary(_ explicit: String?, environment: [String: String] = ProcessInfo.processInfo.environment) throws -> String {
        if let path = [explicit, environment["FIREEMU_BINARY_PATH"]].compactMap({ $0 }).first(where: { !$0.isEmpty }) {
            var directory: ObjCBool = false
            guard FileManager.default.fileExists(atPath: path, isDirectory: &directory),
                  !directory.boolValue, FileManager.default.isExecutableFile(atPath: path) else {
                throw TestWorldError.binaryNotFound("fireemu binary not found or not executable: \(path)")
            }
            return path
        }
        let pathEnv = environment["PATH"] ?? ""
        for dir in pathEnv.split(separator: ":") {
            let candidate = "\(dir)/fireemu"
            if FileManager.default.isExecutableFile(atPath: candidate) {
                return candidate
            }
        }
        throw TestWorldError.binaryNotFound("fireemu binary not found on PATH or FIREEMU_BINARY_PATH")
    }

    private static func waitForReady(
        process: Process,
        readyFile: URL,
        stderrFile: URL,
        stderrDone: () -> Void,
        timeout: TimeInterval
    ) throws -> [String: Any] {
        let deadline = Date().addingTimeInterval(timeout)
        // tmt:ignore[comparison-boundary] the clock never reads the deadline's exact instant in a way a test can fix
        while Date() < deadline {
            if !process.isRunning {
                stderrDone()
                let stderr = String(decoding: (try? Data(contentsOf: stderrFile)) ?? Data(), as: UTF8.self)
                throw TestWorldError.startupFailed("fireemu exited before ready (\(process.terminationStatus)): \(stderr)")
            }
            if let data = try? Data(contentsOf: readyFile),
               let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let sv = obj["schemaVersion"] as? Int, sv == 1,
               let dp = obj["pid"] as? Int, dp > 0,
               let cu = obj["controlUrl"] as? String, !cu.isEmpty,
               let ct = obj["controlToken"] as? String, !ct.isEmpty {
                return obj
            }
            Thread.sleep(forTimeInterval: 0.01)
        }
        throw TestWorldError.startupTimedOut
    }

    fileprivate static func parseEndpoint(_ raw: String) -> Endpoint {
        let target = raw.contains("://") ? raw : "http://\(raw)"
        guard let comps = URLComponents(string: target) else {
            return Endpoint(host: "127.0.0.1", port: 0, url: raw)
        }
        let scheme = comps.scheme ?? "http"
        let host = comps.host ?? "127.0.0.1"
        let port = comps.port ?? (scheme == "https" ? 443 : 80)
        return Endpoint(host: host, port: port, url: "\(scheme)://\(host):\(port)")
    }

    private static func decodeEndpoints(controlUrl: String, hostingUrl: String?, env: [String: String]) -> [String: Endpoint] {
        var out: [String: Endpoint] = ["control": parseEndpoint(controlUrl)]
        for (svc, key) in endpointEnvMap {
            if let val = env[key], !val.isEmpty {
                out[svc] = parseEndpoint(val)
            }
        }
        if let hostingUrl, !hostingUrl.isEmpty {
            out["hosting"] = parseEndpoint(hostingUrl)
        }
        return out
    }

    /// How much longer than the requested wait an awaitIdle request may take: the daemon holds
    /// the answer for up to `timeoutSeconds` and then still has to send it.
    static let awaitIdleRequestMargin: TimeInterval = 5

    /// The HTTP timeout of one awaitIdle request: long enough for the daemon's own wait.
    static func awaitIdleRequestTimeout(requestTimeout: TimeInterval, timeoutSeconds: Int) -> TimeInterval {
        max(requestTimeout, TimeInterval(timeoutSeconds) + awaitIdleRequestMargin)
    }

    fileprivate func isClosed() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    private func nextCheckpointName() -> String {
        stateLock.lock()
        checkpointSeq += 1
        let seq = checkpointSeq
        stateLock.unlock()
        return "cp-\(seq)-\(UUID().uuidString.prefix(8).lowercased())"
    }

    #if compiler(>=6.0)
    @discardableResult
    public func control(method: String, path: String, body: [String: Any]? = nil, isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        let bytes = try body.map { try JSONSerialization.data(withJSONObject: $0) }
        return decodeControl(try await controlData(method: method, path: path, body: bytes))
    }
    #else
    @discardableResult
    public func control(method: String, path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        let bytes = try body.map { try JSONSerialization.data(withJSONObject: $0) }
        return decodeControl(try await controlData(method: method, path: path, body: bytes))
    }
    #endif

    /// Send JSON bytes and return the raw response for decoding on the caller's actor.
    public func controlData(method: String, path: String, body: Data? = nil) async throws -> Data {
        try await sendControl(method: method, path: path, body: body, timeout: requestTimeout)
    }

    private func sendControl(method: String, path: String, body: Data?, timeout: TimeInterval) async throws -> Data {
        if isClosed() { throw TestWorldError.disposed }
        guard path.hasPrefix("/"), !path.hasPrefix("//") else {
            throw TestWorldError.invalidArgument("control path must start with '/': \(path)")
        }
        guard let target = URL(string: path, relativeTo: controlBaseURL)?.absoluteURL,
              target.scheme == controlBaseURL.scheme,
              target.host == controlBaseURL.host,
              target.port == controlBaseURL.port else {
            throw TestWorldError.invalidArgument("control path resolves outside control origin: \(path)")
        }
        var req = URLRequest(url: target)
        // Assigned, not passed to the initializer: swift-corelibs-foundation (Linux) honours a
        // request's timeout over the session's only when the property was set.
        req.timeoutInterval = timeout
        req.httpMethod = method.uppercased()
        req.setValue("Bearer \(controlToken)", forHTTPHeaderField: "Authorization")
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = body
        }
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw TestWorldError.controlFailed(0, "non-HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw TestWorldError.controlFailed(http.statusCode, text)
        }
        return data
    }

    public func resetState() async throws {
        let (baselineOk, err) = stateLock.withLock { (hasBaseline, baselineError) }
        guard baselineOk else {
            throw TestWorldError.baselineUnavailable("startup baseline snapshot was not captured: \(String(describing: err))")
        }
        let encoded = controlPathSegment(Self.baselineSnapshot)
        _ = try await control(method: "POST", path: "/v1/sessions/default/snapshots/\(encoded):restore", body: ["waitForFunctions": true])
    }

    public func rebaseline() async throws {
        _ = try await control(method: "POST", path: "/v1/sessions/default/snapshots", body: ["name": Self.baselineSnapshot])
        stateLock.withLock {
            hasBaseline = true
            baselineError = nil
        }
    }

    public func checkpoint(name: String? = nil) async throws -> String {
        let resolved: String
        if let name, !name.isEmpty {
            resolved = name
        } else {
            resolved = nextCheckpointName()
        }
        guard resolved != Self.baselineSnapshot else {
            throw TestWorldError.invalidArgument("checkpoint name is reserved")
        }
        _ = try await control(method: "POST", path: "/v1/sessions/default/snapshots", body: ["name": resolved])
        return resolved
    }

    public func restore(_ name: String) async throws {
        guard !name.isEmpty else { throw TestWorldError.invalidArgument("checkpoint name must be non-empty") }
        let encoded = controlPathSegment(name)
        _ = try await control(method: "POST", path: "/v1/sessions/default/snapshots/\(encoded):restore", body: ["waitForFunctions": true])
    }

    public func deleteCheckpoint(_ name: String) async throws {
        guard !name.isEmpty, name != Self.baselineSnapshot else {
            throw TestWorldError.invalidArgument("checkpoint name must be non-empty and non-reserved")
        }
        let encoded = controlPathSegment(name)
        _ = try await control(method: "DELETE", path: "/v1/sessions/default/snapshots/\(encoded)")
    }

    #if compiler(>=6.0)
    public func clockGet(isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        try await control(method: "GET", path: "/v1/sessions/default")
    }
    #else
    public func clockGet() async throws -> [String: Any] {
        try await control(method: "GET", path: "/v1/sessions/default")
    }
    #endif

    #if compiler(>=6.0)
    public func clockFreeze(isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:freeze", body: [:])
    }
    #else
    public func clockFreeze() async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:freeze", body: [:])
    }
    #endif

    #if compiler(>=6.0)
    public func clockResume(isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:resume", body: [:])
    }
    #else
    public func clockResume() async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:resume", body: [:])
    }
    #endif

    #if compiler(>=6.0)
    public func clockSet(instant: String, allowBackwards: Bool = false, isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:set", body: ["instant": instant, "allowBackwards": allowBackwards])
    }
    #else
    public func clockSet(instant: String, allowBackwards: Bool = false) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:set", body: ["instant": instant, "allowBackwards": allowBackwards])
    }
    #endif

    #if compiler(>=6.0)
    public func clockAdvance(milliseconds: Int64, isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:advance", body: ["millis": milliseconds])
    }
    #else
    public func clockAdvance(milliseconds: Int64) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:advance", body: ["millis": milliseconds])
    }
    #endif

    #if compiler(>=6.0)
    public func clockAdvanceTo(instant: String, isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:advanceTo", body: ["instant": instant])
    }
    #else
    public func clockAdvanceTo(instant: String) async throws -> [String: Any] {
        try await control(method: "POST", path: "/v1/sessions/default/clock:advanceTo", body: ["instant": instant])
    }
    #endif

    #if compiler(>=6.0)
    public func clockRunDue(budget: Int = 1000, isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        guard (1...10000).contains(budget) else {
            throw TestWorldError.invalidArgument("budget must be between 1 and 10000")
        }
        return try await control(method: "POST", path: "/v1/sessions/default/clock:runDue", body: ["budget": budget])
    }
    #else
    public func clockRunDue(budget: Int = 1000) async throws -> [String: Any] {
        guard (1...10000).contains(budget) else {
            throw TestWorldError.invalidArgument("budget must be between 1 and 10000")
        }
        return try await control(method: "POST", path: "/v1/sessions/default/clock:runDue", body: ["budget": budget])
    }
    #endif

    #if compiler(>=6.0)
    public func awaitIdle(scope: String = "runnable", timeoutSeconds: Int = 20, isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        decodeControl(try await idleData(scope: scope, timeoutSeconds: timeoutSeconds))
    }
    #else
    public func awaitIdle(scope: String = "runnable", timeoutSeconds: Int = 20) async throws -> [String: Any] {
        decodeControl(try await idleData(scope: scope, timeoutSeconds: timeoutSeconds))
    }
    #endif

    private func idleData(scope: String, timeoutSeconds: Int) async throws -> Data {
        guard scope == "runnable" || scope == "all" else {
            throw TestWorldError.invalidArgument("scope must be 'runnable' or 'all'")
        }
        guard (0...600).contains(timeoutSeconds) else {
            throw TestWorldError.invalidArgument("timeoutSeconds must be between 0 and 600")
        }
        return try await sendControl(
            method: "POST",
            path: "/v1/sessions/default:awaitIdle",
            body: try JSONSerialization.data(withJSONObject: ["scope": scope, "timeoutSeconds": timeoutSeconds]),
            timeout: Self.awaitIdleRequestTimeout(requestTimeout: requestTimeout, timeoutSeconds: timeoutSeconds)
        )
    }

    /// Creates an isolated copy-on-write clone inside the same daemon via `POST /v1/worlds`.
    public func clone(functions: String? = nil) async throws -> ClonedTestWorld {
        var reqBody: [String: Any] = [:]
        if let functions, !functions.isEmpty {
            reqBody["functions"] = functions
        }
        let desc = try await control(method: "POST", path: "/v1/worlds", body: reqBody)
        guard let id = desc["id"] as? String, !id.isEmpty,
              let token = desc["controlToken"] as? String, !token.isEmpty,
              let rawEndpoints = desc["endpoints"] as? [String: Any],
              let controlHost = rawEndpoints["control"] as? String, !controlHost.isEmpty else {
            throw TestWorldError.startupFailed("invalid clone descriptor returned by /v1/worlds")
        }
        let controlUrlStr = controlHost.contains("://") ? controlHost : "http://\(controlHost)"
        guard let parsedControl = URL(string: controlUrlStr.trimmingCharacters(in: CharacterSet(charactersIn: "/"))) else {
            throw TestWorldError.startupFailed("invalid clone controlUrl: \(controlUrlStr)")
        }
        let env = (desc["environment"] as? [String: String]) ?? [:]
        let parsedEndpoints = Self.decodeEndpoints(controlUrl: controlUrlStr, hostingUrl: nil, env: env)
        return ClonedTestWorld(
            id: id,
            projectId: projectId,
            endpoints: parsedEndpoints,
            environment: env,
            controlBaseURL: parsedControl,
            controlToken: token,
            assertHost: desc["firestoreAssertHost"] as? String,
            assertionToken: desc["assertionToken"] as? String,
            requestTimeout: requestTimeout,
            session: session,
            parent: self
        )
    }

    private var waitedForDiagnostics = false

    private func waitForDiagnostics() {
        guard !waitedForDiagnostics else { return }
        waitedForDiagnostics = true
        _ = stderrDone.wait(timeout: .now() + 2.0)
    }

    public func dispose() {
        let shouldClose: Bool = stateLock.withLock {
            if closed { return false }
            closed = true
            return true
        }
        if !shouldClose { return }
        try? stdinPipe.fileHandleForWriting.close()
        if process.isRunning {
            process.terminate()
            let deadline = Date().addingTimeInterval(5)
            // tmt:ignore[comparison-boundary] the clock never reads the deadline's exact instant in a way a test can fix
            while process.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.02)
            }
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
                process.waitUntilExit()
            }
        }
        waitForDiagnostics()
        session.invalidateAndCancel()
        try? FileManager.default.removeItem(at: tempDir)
    }
}

/// An isolated copy-on-write clone forked from a parent `TestWorld` via `POST /v1/worlds`.
public final class ClonedTestWorld: @unchecked Sendable {
    public let id: String
    public let projectId: String
    public let endpoints: [String: Endpoint]
    public let assertHost: String?
    public var assertAddress: Endpoint? { assertHost.map(TestWorld.parseEndpoint) }
    public let assertHeaders: [String: String]?
    public let environment: [String: String]

    private let stateLock = NSLock()
    private let controlBaseURL: URL
    private let controlToken: String
    private let requestTimeout: TimeInterval
    private let session: URLSession
    private let parent: TestWorld
    private var closed = false

    fileprivate init(
        id: String,
        projectId: String,
        endpoints: [String: Endpoint],
        environment: [String: String],
        controlBaseURL: URL,
        controlToken: String,
        assertHost: String?,
        assertionToken: String?,
        requestTimeout: TimeInterval,
        session: URLSession,
        parent: TestWorld
    ) {
        self.id = id
        self.projectId = projectId
        self.endpoints = endpoints
        self.environment = environment
        self.controlBaseURL = controlBaseURL
        self.controlToken = controlToken
        self.assertHost = assertHost
        self.assertHeaders = assertionToken.map { ["x-fireemu-assertion-token": $0] }
        self.requestTimeout = requestTimeout
        self.session = session
        self.parent = parent
    }

    #if compiler(>=6.0)
    @discardableResult
    public func control(method: String, path: String, body: [String: Any]? = nil, isolation: isolated (any Actor)? = #isolation) async throws -> [String: Any] {
        let bytes = try body.map { try JSONSerialization.data(withJSONObject: $0) }
        return decodeControl(try await controlData(method: method, path: path, body: bytes))
    }
    #else
    @discardableResult
    public func control(method: String, path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        let bytes = try body.map { try JSONSerialization.data(withJSONObject: $0) }
        return decodeControl(try await controlData(method: method, path: path, body: bytes))
    }
    #endif

    /// Send JSON bytes and return the raw response for decoding on the caller's actor.
    public func controlData(method: String, path: String, body: Data? = nil) async throws -> Data {
        try await sendControl(method: method, path: path, body: body)
    }

    private func sendControl(method: String, path: String, body: Data?) async throws -> Data {
        let isDisposed = stateLock.withLock { closed }
        if isDisposed || parent.isClosed() { throw TestWorldError.disposed }
        guard path.hasPrefix("/"), !path.hasPrefix("//") else {
            throw TestWorldError.invalidArgument("control path must start with '/': \(path)")
        }
        guard let target = URL(string: path, relativeTo: controlBaseURL)?.absoluteURL,
              target.scheme == controlBaseURL.scheme,
              target.host == controlBaseURL.host,
              target.port == controlBaseURL.port else {
            throw TestWorldError.invalidArgument("control path resolves outside control origin: \(path)")
        }
        var req = URLRequest(url: target)
        req.timeoutInterval = requestTimeout
        req.httpMethod = method.uppercased()
        req.setValue("Bearer \(controlToken)", forHTTPHeaderField: "Authorization")
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = body
        }
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw TestWorldError.controlFailed(0, "non-HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let text = String(data: data, encoding: .utf8) ?? ""
            throw TestWorldError.controlFailed(http.statusCode, text)
        }
        return data
    }

    public func dispose() async throws {
        if stateLock.withLock({ closed }) { return }
        if parent.isClosed() {
            stateLock.withLock { closed = true }
            return
        }
        let encoded = controlPathSegment(id)
        do {
            _ = try await parent.control(method: "DELETE", path: "/v1/worlds/\(encoded)")
        } catch TestWorldError.disposed {
            stateLock.withLock { closed = true }
            return
        }
        stateLock.withLock { closed = true }
    }
}

#if compiler(>=6.0)
public func withTestWorld<T>(
    options: TestWorldOptions = TestWorldOptions(),
    isolation: isolated (any Actor)? = #isolation,
    _ body: (TestWorld) async throws -> sending T
) async throws -> T {
    let world = try await TestWorld(options: options)
    defer { world.dispose() }
    return try await body(world)
}
#else
public func withTestWorld<T>(
    options: TestWorldOptions = TestWorldOptions(),
    _ body: (TestWorld) async throws -> T
) async throws -> T {
    let world = try await TestWorld(options: options)
    defer { world.dispose() }
    return try await body(world)
}
#endif
