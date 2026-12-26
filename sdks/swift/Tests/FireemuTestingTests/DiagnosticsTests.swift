import Foundation
import XCTest
@testable import FireemuTesting

final class DiagnosticsTests: XCTestCase, @unchecked Sendable {
    func testLineBounds() {
        var line = DiagnosticLine()
        line.append(Data("ignored:".utf8))
        line.append(Data(repeating: 97, count: 200000))
        XCTAssertEqual(line.pending.count, 8)
        line = DiagnosticLine()
        line.append(Data("warning".utf8))
        line.append(Data(":".utf8))
        line.append(Data(repeating: 97, count: 131063))
        line.append(Data("xy".utf8))
        XCTAssertEqual(line.pending.count, 131072)
        XCTAssertEqual(line.pending.last, 120)
    }

    func testWorlds() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let script = #"""
#!/usr/bin/env python3
import http.server, json, os, sys
from pathlib import Path

def emit(data):
    os.write(2, data)

emit(b'fireemu up\nREADY\n\nprefix warning: hidden\nwarn')
emit(b'ing: start\n')
if sys.argv[0].endswith('missing'):
    Path(sys.argv[sys.argv.index('--ready-file') + 1]).with_name('daemon.stderr.log').unlink()
    sys.exit(2)
if sys.argv[0].endswith('fail'):
    emit(b'\xfffatal detail')
    import subprocess
    root = Path(sys.argv[sys.argv.index('--ready-file') + 1]).parent
    subprocess.Popen([sys.executable, '-c',
        'import os,sys,time\nfor _ in range(300):\n if not os.path.isdir(sys.argv[1]): break\n time.sleep(.02)', str(root)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    sys.exit(2)

emit(b'x' * 200000 + b'warning: hidden\nwarn')
emit(b'ing: ' + b'a' * 200000 + b'\nno')

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        emit(b'te: late\r\nwarning: early\n')
        self.reply()

    def do_POST(self):
        emit(b'warning: tail')
        self.reply()

    def reply(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *args):
        pass

server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
ready = Path(sys.argv[sys.argv.index('--ready-file') + 1])
ready.write_text(json.dumps(dict(schemaVersion=1, pid=os.getpid(),
    controlUrl='http://127.0.0.1:%d' % server.server_port, controlToken='test')))
server.serve_forever()
"""#
        let capture = dir.appendingPathComponent("output")
        try Data().write(to: capture)
        @Sendable func run(_ name: String) async throws {
            let bin = dir.appendingPathComponent(name)
            try script.write(to: bin, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: bin.path)
            let world = try await TestWorld(options: TestWorldOptions(binaryPath: bin.path, startupTimeoutSeconds: 4))
            defer { world.dispose() }
            let deadline = Date().addingTimeInterval(2)
            while Date() < deadline {
                if try String(contentsOf: capture, encoding: .utf8).contains("warning: early\n") { return }
                try await Task.sleep(nanoseconds: 10_000_000)
            }
            XCTFail("missing live warning")
        }
        let handle = try FileHandle(forWritingTo: capture)
        let saved = dup(STDERR_FILENO)
        defer {
            dup2(saved, STDERR_FILENO)
            close(saved)
        }
        dup2(handle.fileDescriptor, STDERR_FILENO)
        async let first: Void = run("one")
        async let second: Void = run("two")
        _ = try await (first, second)
        dup2(saved, STDERR_FILENO)
        try handle.close()
        let data = try Data(contentsOf: capture)
        let lines = data.split(separator: 10, omittingEmptySubsequences: false).map { String(decoding: $0, as: UTF8.self) }
        let expected = ["warning: early", "warning: start", "warning: " + String(repeating: "a", count: 131072 - 9), "note: late\r", "warning: tail"]
        XCTAssertEqual(lines.sorted(), (expected + expected + [""]).sorted())
        do {
            try await run("missing")
            XCTFail("expected startup failure")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("exited before ready"))
        }
        let start = Date()
        do {
            try await run("fail")
            XCTFail("expected startup failure")
        } catch {
            XCTAssertGreaterThan(Date().timeIntervalSince(start), 1.8)
            XCTAssertLessThan(Date().timeIntervalSince(start), 4)
            XCTAssertTrue(error.localizedDescription.contains("fireemu up"))
            XCTAssertTrue(error.localizedDescription.contains("fatal detail"))
        }
    }
}
