import Foundation
import XCTest
@testable import FireemuTesting

final class TestWorldTests: XCTestCase, @unchecked Sendable {
    func testAssertionAccess() async throws {
        let environment = ProcessInfo.processInfo.environment
        guard let binary = environment["FIREEMU_TEST_BINARY"], !binary.isEmpty else {
            if environment["FIREEMU_REQUIRE_LIVE_TESTS"] == "1" {
                return XCTFail("Set FIREEMU_TEST_BINARY to run live tests")
            }
            throw XCTSkip("Requires fireemu")
        }
        let world = try await TestWorld(options: .init(binaryPath: binary, services: ["firestore"], extraArgs: ["--firestore-assertion-port"]))
        defer { world.dispose() }
        let clone = try await world.clone()
        let host = try XCTUnwrap(world.assertHost)
        let token = try XCTUnwrap(world.assertHeaders?["x-fireemu-assertion-token"])
        XCTAssertEqual(token.count, 64)
        XCTAssertEqual(world.assertAddress?.host, "127.0.0.1")
        XCTAssertEqual(world.assertAddress?.url, "http://" + host)
        XCTAssertFalse(world.environment.values.contains(token))
        XCTAssertFalse(world.environment.values.contains(host))
        XCTAssertNotEqual(clone.assertHost, host)
        XCTAssertNotNil(clone.assertAddress)
        XCTAssertNotEqual(clone.assertHeaders, world.assertHeaders)
        XCTAssertEqual(clone.assertHeaders?["x-fireemu-assertion-token"]?.count, 64)
        try await clone.dispose()
    }

    func testControlPathSegment() {
        XCTAssertEqual(controlPathSegment("a b/../:restore"), "a%20b%2F..%2F%3Arestore")
        XCTAssertEqual(controlPathSegment(".."), "%2E%2E")
        XCTAssertEqual(controlPathSegment("a~_%?#"), "a~_%25%3F%23")
    }

    func testInvalidBinaryEnvironment() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        for exists in [false, true] {
            if exists { try Data().write(to: file) }
            XCTAssertThrowsError(try TestWorld.resolveBinary(nil, environment: ["FIREEMU_BINARY_PATH": file.path])) {
                XCTAssertTrue($0.localizedDescription.contains(file.path))
            }
        }
    }

    #if compiler(>=6.0)
    @MainActor
    func testMainActorWorld() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let binary = try writeMockDaemon(in: dir, pid: "os.getpid()", hostingUrl: "")
        final class ResultBox {}
        let box: ResultBox = try await withTestWorld(options: options(binary)) { world in
            MainActor.assertIsolated()
            let data = try await world.controlData(method: "GET", path: "/health/ready")
            XCTAssertFalse(data.isEmpty)
            let status = try await world.control(method: "GET", path: "/health/ready")
            let clock = try await world.clockAdvance(milliseconds: 1)
            let idle = try await world.awaitIdle()
            let current = try await world.clockGet()
            let frozen = try await world.clockFreeze()
            let set = try await world.clockSet(instant: "2026-02-01T00:00:00Z")
            let advanced = try await world.clockAdvanceTo(instant: "2026-02-01T00:00:01Z")
            let due = try await world.clockRunDue()
            let resumed = try await world.clockResume()
            for response in [status, clock, idle, current, frozen, set, advanced, due, resumed] {
                XCTAssertEqual(response["ok"] as? Bool, true)
            }
            return ResultBox()
        }
        _ = box
    }
    #endif

    func testEndpointParsingAndOptionsDefaults() {
        let opts = TestWorldOptions()
        XCTAssertEqual(opts.projectId, "demo-fireemu")
        XCTAssertEqual(opts.services, ["auth", "firestore", "storage"])
    }

    func testLifecycleCheckpointsClockAndValidationGuards() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fireemu-swift-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        // Spin up a tiny Python stdlib HTTP server as mock control plane
        let serverScript = tmpDir.appendingPathComponent("mock_fireemu.py")
        let argsFile = tmpDir.appendingPathComponent("args.txt")
        let py = """
        import http.server, json, os, sys, threading
        from pathlib import Path
        args = sys.argv[1:]
        Path(\(String(reflecting: argsFile.path))).write_text("\\n".join(args))
        ready_file = Path(args[args.index("--ready-file") + 1])
        calls = []
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _h(self, m):
                n = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(n) if n else b""
                calls.append(f"{m} {self.path}")
                out = {"calls": calls} if self.path == "/v1/calls" else {"ok": True, "idle": True}
                b = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            def do_GET(self): self._h("GET")
            def do_POST(self): self._h("POST")
            def do_DELETE(self): self._h("DELETE")
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = s.server_address[1]
        threading.Thread(target=s.serve_forever, daemon=True).start()
        ready_file.write_text(json.dumps({
            "schemaVersion": 1,
            "pid": os.getpid(),
            "projectId": "demo-swift",
            "controlUrl": f"http://127.0.0.1:{port}",
            "controlToken": "mock-token",
            "environment": {"FIRESTORE_EMULATOR_HOST": "127.0.0.1:18084"},
            "hostingUrl": "https://127.0.0.1:18085",
        }))
        sys.stdin.read()
        s.shutdown()
        """
        try py.write(to: serverScript, atomically: true, encoding: .utf8)

        let mockBin = tmpDir.appendingPathComponent("fireemu")
        // Non-exec wrapper simulates npm launcher where launcher PID != daemon PID
        let wrapper = "#!/bin/sh\n/usr/bin/python3 \"\(serverScript.path)\" \"$@\"\n"
        try wrapper.write(to: mockBin, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: mockBin.path)

        try await withTestWorld(
            options: TestWorldOptions(
                binaryPath: mockBin.path,
                projectId: "demo-swift",
                services: ["firestore"],
                noConfigDiscovery: true,
                clockStart: "2026-01-31T23:59:00Z"
            )
        ) { world in
            XCTAssertEqual(world.endpoints["firestore"]?.port, 18084)
            XCTAssertEqual(world.endpoints["hosting"]?.port, 18085)

            try await world.rebaseline()
            let cp = try await world.checkpoint(name: "snap-1")
            XCTAssertEqual(cp, "snap-1")
            try await world.restore(cp)
            try await world.deleteCheckpoint(cp)
            try await world.resetState()

            _ = try await world.clockAdvance(milliseconds: 5000)
            _ = try await world.clockRunDue(budget: 1)
            _ = try await world.clockRunDue(budget: 10000)
            _ = try await world.awaitIdle(scope: "runnable", timeoutSeconds: 0)
            _ = try await world.awaitIdle(scope: "all", timeoutSeconds: 600)

            do {
                _ = try await world.checkpoint(name: "__fireemu_baseline__")
                XCTFail("expected reserved checkpoint error")
            } catch {}

            do {
                try await world.deleteCheckpoint("__fireemu_baseline__")
                XCTFail("expected reserved deleteCheckpoint error")
            } catch {}

            do {
                _ = try await world.clockRunDue(budget: 0)
                XCTFail("expected budget=0 error")
            } catch {}

            do {
                _ = try await world.awaitIdle(scope: "invalid", timeoutSeconds: 10)
                XCTFail("expected invalid scope error")
            } catch {}

            do {
                _ = try await world.control(method: "GET", path: "http://evil.example/x")
                XCTFail("expected outside origin error")
            } catch {}
        }
        let passedArgs = try String(contentsOf: argsFile, encoding: .utf8)
        XCTAssertTrue(passedArgs.contains("--clock-start\n2026-01-31T23:59:00Z"))
    }

    func testAwaitIdleRequestTimeoutCoversTheWait() {
        XCTAssertEqual(TestWorld.awaitIdleRequestTimeout(requestTimeout: 80, timeoutSeconds: 0), 80)
        XCTAssertEqual(TestWorld.awaitIdleRequestTimeout(requestTimeout: 80, timeoutSeconds: 75), 80)
        XCTAssertEqual(TestWorld.awaitIdleRequestTimeout(requestTimeout: 80, timeoutSeconds: 76), 81)
        XCTAssertEqual(TestWorld.awaitIdleRequestTimeout(requestTimeout: 80, timeoutSeconds: 120), 125)
        XCTAssertEqual(TestWorld.awaitIdleRequestTimeout(requestTimeout: 80, timeoutSeconds: 600), 605)
        XCTAssertEqual(TestWorld.awaitIdleRequestTimeout(requestTimeout: 1, timeoutSeconds: 3), 8)
        XCTAssertEqual(TestWorld.awaitIdleRequestTimeout(requestTimeout: 700, timeoutSeconds: 600), 700)
    }

    func testAwaitIdleOutlivesRequestTimeout() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fireemu-swift-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        // The mock holds awaitIdle and /v1/slow for 2 s, as the daemon holds an awaitIdle answer.
        let serverScript = tmpDir.appendingPathComponent("mock_fireemu.py")
        let py = """
        import http.server, json, os, sys, threading, time
        from pathlib import Path
        args = sys.argv[1:]
        ready_file = Path(args[args.index("--ready-file") + 1])
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _h(self):
                n = int(self.headers.get("Content-Length") or "0")
                if n: self.rfile.read(n)
                if self.path.endswith(":awaitIdle") or self.path == "/v1/slow":
                    time.sleep(2)
                b = json.dumps({"ok": True, "idle": True}).encode()
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    self.wfile.write(b)
                except OSError:
                    pass
            def do_GET(self): self._h()
            def do_POST(self): self._h()
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = s.server_address[1]
        threading.Thread(target=s.serve_forever, daemon=True).start()
        ready_file.write_text(json.dumps({
            "schemaVersion": 1,
            "pid": os.getpid(),
            "projectId": "demo-swift",
            "controlUrl": f"http://127.0.0.1:{port}",
            "controlToken": "mock-token",
            "environment": {},
        }))
        sys.stdin.read()
        s.shutdown()
        """
        try py.write(to: serverScript, atomically: true, encoding: .utf8)
        let mockBin = tmpDir.appendingPathComponent("fireemu")
        try "#!/bin/sh\nexec /usr/bin/python3 \"\(serverScript.path)\" \"$@\"\n"
            .write(to: mockBin, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: mockBin.path)

        try await withTestWorld(
            options: TestWorldOptions(
                binaryPath: mockBin.path,
                services: ["firestore"],
                noConfigDiscovery: true,
                requestTimeoutSeconds: 1
            )
        ) { world in
            // The daemon answers a little after its own timeoutSeconds; the request must outlast both.
            let idle = try await world.awaitIdle(scope: "all", timeoutSeconds: 1)
            XCTAssertEqual(idle["idle"] as? Bool, true)
            // Every other control request keeps requestTimeoutSeconds.
            do {
                _ = try await world.control(method: "GET", path: "/v1/slow")
                XCTFail("a control request slower than requestTimeoutSeconds must time out")
            } catch let error as URLError {
                XCTAssertEqual(error.code, .timedOut)
            }
        }
    }

    /// A mock daemon that writes a ready descriptor with the given pid expression and hosting URL.
    private func writeMockDaemon(
        in tmpDir: URL,
        pid: String,
        hostingUrl: String,
        beforeReady: String = "",
        afterReady: String = "sys.stdin.read()"
    ) throws -> URL {
        let serverScript = tmpDir.appendingPathComponent("mock_fireemu.py")
        let py = """
        import http.server, json, os, sys, threading
        from pathlib import Path
        args = sys.argv[1:]
        ready_file = Path(args[args.index("--ready-file") + 1])
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _h(self):
                n = int(self.headers.get("Content-Length") or "0")
                if n: self.rfile.read(n)
                b = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            def do_GET(self): self._h()
            def do_POST(self): self._h()
            def do_DELETE(self): self._h()
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = s.server_address[1]
        threading.Thread(target=s.serve_forever, daemon=True).start()
        \(beforeReady)
        ready_file.write_text(json.dumps({
            "schemaVersion": 1,
            "pid": \(pid),
            "projectId": "demo-swift",
            "controlUrl": f"http://127.0.0.1:{port}",
            "controlToken": "mock-token",
            "environment": {},
            "hostingUrl": "\(hostingUrl)",
        }))
        \(afterReady)
        s.shutdown()
        """
        try py.write(to: serverScript, atomically: true, encoding: .utf8)
        let mockBin = tmpDir.appendingPathComponent("fireemu")
        try "#!/bin/sh\nexec /usr/bin/python3 \"\(serverScript.path)\" \"$@\"\n"
            .write(to: mockBin, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: mockBin.path)
        return mockBin
    }

    private func options(_ mockBin: URL, startupTimeoutSeconds: TimeInterval = 30) -> TestWorldOptions {
        TestWorldOptions(
            binaryPath: mockBin.path,
            projectId: "demo-swift",
            services: ["firestore"],
            noConfigDiscovery: true,
            startupTimeoutSeconds: startupTimeoutSeconds
        )
    }

    func testReadyPidMustBePositive() async throws {
        // The daemon's pid is at least 1: a descriptor naming pid 0 or below is not ready, and pid 1 is.
        for pid in ["0", "-1"] {
            let tmpDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("fireemu-swift-test-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tmpDir) }
            let mockBin = try writeMockDaemon(in: tmpDir, pid: pid, hostingUrl: "http://127.0.0.1:18085")
            do {
                _ = try await TestWorld(options: options(mockBin, startupTimeoutSeconds: 1.5))
                XCTFail("pid \(pid) must not be ready")
            } catch TestWorldError.startupTimedOut {
            }
        }
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fireemu-swift-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let mockBin = try writeMockDaemon(in: tmpDir, pid: "1", hostingUrl: "http://127.0.0.1:18085")
        try await withTestWorld(options: options(mockBin)) { world in
            XCTAssertEqual(world.endpoints["hosting"]?.port, 18085)
        }
    }

    func testAnEndpointWithoutAPortTakesItsSchemeDefault() async throws {
        for (url, port) in [("https://example.test", 443), ("http://example.test", 80)] {
            let tmpDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("fireemu-swift-test-\(UUID().uuidString)", isDirectory: true)
            try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
            defer { try? FileManager.default.removeItem(at: tmpDir) }
            let mockBin = try writeMockDaemon(in: tmpDir, pid: "os.getpid()", hostingUrl: url)
            try await withTestWorld(options: options(mockBin)) { world in
                XCTAssertEqual(world.endpoints["hosting"]?.port, port, url)
                XCTAssertEqual(world.endpoints["hosting"]?.host, "example.test")
            }
        }
    }

    func testDisposeLetsTheDaemonExitAfterSigterm() async throws {
        // A daemon that needs a moment after SIGTERM finishes its shutdown: dispose waits for it
        // rather than killing it at once.
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fireemu-swift-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let marker = tmpDir.appendingPathComponent("clean-exit")
        let mockBin = try writeMockDaemon(
            in: tmpDir,
            pid: "os.getpid()",
            hostingUrl: "http://127.0.0.1:18085",
            beforeReady: """
            import signal, time
            if hasattr(signal, "pthread_sigmask"):
                signal.pthread_sigmask(signal.SIG_UNBLOCK, {signal.SIGTERM})
            def _term(*_):
                time.sleep(0.3)
                Path("\(marker.path)").write_text("done")
                os._exit(0)
            signal.signal(signal.SIGTERM, _term)
            """,
            afterReady: "while True: time.sleep(60)"
        )
        let world = try await TestWorld(options: options(mockBin))
        world.dispose()
        XCTAssertTrue(FileManager.default.fileExists(atPath: marker.path))
    }

    @MainActor
    private static func checkControlData(_ world: TestWorld, _ clone: ClonedTestWorld) async throws {
        #if compiler(>=6.0)
        let status = try await clone.control(method: "GET", path: "/health/ready")
        XCTAssertEqual(status["ok"] as? Bool, true)
        #endif
        for data in [try await world.controlData(method: "GET", path: "/health/ready"),
                     try await clone.controlData(method: "GET", path: "/health/ready")] {
            XCTAssertTrue(try JSONSerialization.jsonObject(with: data) is [String: Any])
        }
    }

    func testProfileCloneAndConcurrentSendableAccess() async throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fireemu-swift-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let serverScript = tmpDir.appendingPathComponent("mock_fireemu.py")
        let argsFile = tmpDir.appendingPathComponent("args.txt")
        let py = """
        import http.server, json, os, sys, threading
        from pathlib import Path
        args = sys.argv[1:]
        Path(\(String(reflecting: argsFile.path))).write_text("\\n".join(args))
        ready_file = Path(args[args.index("--ready-file") + 1])
        deleted = []
        seq = [0]
        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _reply(self, obj):
                b = json.dumps(obj).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)
            def do_GET(self):
                self._reply({"ok": True, "deleted": deleted})
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or "0")
                if n: self.rfile.read(n)
                if self.path == "/v1/worlds":
                    seq[0] += 1
                    cid = f"w-{seq[0]}"
                    self._reply({
                        "id": cid,
                        "controlToken": "clone-tok",
                        "endpoints": {"control": f"127.0.0.1:{s.server_address[1]}"},
                        "environment": {"FIRESTORE_EMULATOR_HOST": f"127.0.0.1:{20000 + seq[0]}"},
                    })
                    return
                self._reply({"ok": True})
            def do_DELETE(self):
                deleted.append(self.path)
                self._reply({"ok": True})
        s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        port = s.server_address[1]
        threading.Thread(target=s.serve_forever, daemon=True).start()
        ready_file.write_text(json.dumps({
            "schemaVersion": 1,
            "pid": os.getpid(),
            "projectId": "demo-swift",
            "controlUrl": f"http://127.0.0.1:{port}",
            "controlToken": "mock-token",
            "environment": {"FIRESTORE_EMULATOR_HOST": "127.0.0.1:18084"},
        }))
        sys.stdin.read()
        s.shutdown()
        """
        try py.write(to: serverScript, atomically: true, encoding: .utf8)
        let mockBin = tmpDir.appendingPathComponent("fireemu")
        try "#!/bin/sh\nexec /usr/bin/python3 \"\(serverScript.path)\" \"$@\"\n"
            .write(to: mockBin, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: mockBin.path)

        try await withTestWorld(
            options: TestWorldOptions(
                binaryPath: mockBin.path,
                projectId: "demo-swift",
                services: ["firestore"],
                noConfigDiscovery: true,
                profile: "emulator"
            )
        ) { world in
            // Concurrent Sendable access from TaskGroup (Swift 6 strict concurrency check)
            let cloneIds = try await withThrowingTaskGroup(of: String.self) { group in
                for _ in 0..<4 {
                    group.addTask {
                        let clone = try await world.clone(functions: "none")
                        try await Self.checkControlData(world, clone)
                        let cid = clone.id
                        try await clone.dispose()
                        return cid
                    }
                }
                var ids: [String] = []
                for try await cid in group { ids.append(cid) }
                return ids
            }
            XCTAssertEqual(cloneIds.count, 4)
            let state = try await world.control(method: "GET", path: "/v1/deleted")
            let deleted = (state["deleted"] as? [String]) ?? []
            XCTAssertEqual(deleted.count, 4)
        }
        let passedArgs = try String(contentsOf: argsFile, encoding: .utf8)
        XCTAssertTrue(passedArgs.contains("--profile\nemulator"))
    }
}
