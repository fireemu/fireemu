package io.fireemu.testing;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import static org.junit.jupiter.api.Assertions.*;

class DiagnosticsTest {
    private void run(Path binary) throws Exception {
        Files.writeString(binary, "#!/usr/bin/env python3\n"
                + "import http.server, json, os, sys\n"
                + "from pathlib import Path\n"
                + "\n"
                + "def emit(data):\n"
                + "    os.write(2, data)\n"
                + "\n"
                + "emit(b'fireemu up\\nREADY\\n\\nprefix warning: hidden\\nwarn')\n"
                + "emit(b'ing: start\\n')\n"
                + "if sys.argv[0].endswith('fail'):\n"
                + "    emit(b'fatal detail')\n"
                + "    import subprocess\n"
                + "    root = Path(sys.argv[sys.argv.index('--ready-file') + 1]).parent\n"
                + "    subprocess.Popen([sys.executable, '-c',\n"
                + "        'import os,sys,time\\nfor _ in range(300):\\n if not os.path.isdir(sys.argv[1]): break\\n time.sleep(.02)', str(root)],\n"
                + "        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)\n"
                + "    sys.exit(2)\n"
                + "\n"
                + "emit(b'x' * 200000 + b'warning: hidden\\nwarn')\n"
                + "emit(b'ing: ' + b'a' * 200000 + b'\\n')\n"
                + "emit(b'no')\n"
                + "class Handler(http.server.BaseHTTPRequestHandler):\n"
                + "    def do_GET(self):\n"
                + "        emit(b'te: late\\r\\n')\n"
                + "        self.reply()\n"
                + "\n"
                + "    def do_POST(self):\n"
                + "        emit(b'warning: tail')\n"
                + "        self.reply()\n"
                + "\n"
                + "    def reply(self):\n"
                + "        self.send_response(200)\n"
                + "        self.end_headers()\n"
                + "        self.wfile.write(b'{}')\n"
                + "\n"
                + "    def log_message(self, *args):\n"
                + "        pass\n"
                + "\n"
                + "server = http.server.HTTPServer(('127.0.0.1', 0), Handler)\n"
                + "ready = Path(sys.argv[sys.argv.index('--ready-file') + 1])\n"
                + "ready.write_text(json.dumps(dict(schemaVersion=1, pid=os.getpid(),\n"
                + "    controlUrl='http://127.0.0.1:%d' % server.server_port, controlToken='test')))\n"
                + "server.serve_forever()\n");
        assertTrue(binary.toFile().setExecutable(true));
        try (TestWorld world = TestWorld.start(TestWorldOptions.builder().binaryPath(binary).build())) {
            assertNotNull(world);
        }
    }

    @Test
    void worlds(@TempDir Path dir) throws Exception {
        var pool = Executors.newFixedThreadPool(2);
        var output = new ByteArrayOutputStream();
        var saved = System.err;
        try {
            System.setErr(new PrintStream(output));
            var first = pool.submit(() -> { run(dir.resolve("one")); return null; });
            var second = pool.submit(() -> { run(dir.resolve("two")); return null; });
            first.get();
            second.get();
            String[] lines = output.toString().split("\n", -1);
            Arrays.sort(lines);
            assertArrayEquals(new String[]{"", "note: late\r", "note: late\r", "warning: " + "a".repeat(128 * 1024 - 9),
                    "warning: " + "a".repeat(128 * 1024 - 9), "warning: start",
                    "warning: start", "warning: tail", "warning: tail"}, lines);
            long start = System.nanoTime();
            var error = assertThrows(IllegalStateException.class, () -> run(dir.resolve("fail")));
            assertTrue(System.nanoTime() - start < 4_000_000_000L);
            assertTrue(error.getMessage().contains("fireemu up"));
            assertTrue(error.getMessage().contains("fatal detail"));
        } finally {
            System.setErr(saved);
            pool.shutdownNow();
        }
    }
}
