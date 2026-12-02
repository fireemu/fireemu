package io.fireemu.testing;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

class TestWorldTest {
    @Test
    void lifecycleClockRebaselineAndValidation(@TempDir Path tempDir) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath());
            byte[] resp = "{\"ok\":true,\"idle\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, resp.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(resp);
            }
        });
        server.start();
        int port = server.getAddress().getPort();

        try {
            Path mockBin = tempDir.resolve("fireemu");
            Path argsFile = tempDir.resolve("args.txt");
            String descJson = "{\"schemaVersion\":1,\"pid\":999999,\"projectId\":\"demo-jvm\","
                + "\"controlUrl\":\"http://127.0.0.1:" + port + "\","
                + "\"controlToken\":\"mock-token\","
                + "\"environment\":{\"FIRESTORE_EMULATOR_HOST\":\"127.0.0.1:18082\"}}";
            String script = "#!/bin/sh\n"
                + "ready=\"\"\n"
                + "printf '%s\\n' \"$@\" > '" + argsFile + "'\n"
                + "while [ $# -gt 0 ]; do\n"
                + "  if [ \"$1\" = \"--ready-file\" ]; then ready=\"$2\"; shift 2; continue; fi\n"
                + "  shift\n"
                + "done\n"
                + "printf '%s' '" + descJson + "' > \"$ready\"\n"
                + "cat >/dev/null\n";
            Files.writeString(mockBin, script);
            Files.setPosixFilePermissions(mockBin, PosixFilePermissions.fromString("rwxr-xr-x"));

            TestWorldOptions opts = TestWorldOptions.builder()
                .binaryPath(mockBin)
                .projectId("demo-jvm")
                .services("firestore")
                .clockStart("2026-01-31T23:59:00Z")
                .noConfigDiscovery(true)
                .build();

            try (TestWorld world = TestWorld.start(opts)) {
                assertEquals(18082, world.endpoints().get("firestore").port());
                world.rebaseline();
                String cp = world.checkpoint("before");
                assertEquals("before", cp);
                world.clockAdvance(Duration.ofSeconds(30));
                world.clockRunDue(1);
                world.clockRunDue(10000);
                world.awaitIdle("runnable", 0);
                world.awaitIdle("all", 600);
                world.restore(cp);
                world.deleteCheckpoint(cp);
                world.resetState();

                assertThrows(IllegalArgumentException.class, () -> world.checkpoint("__fireemu_baseline__"));
                assertThrows(IllegalArgumentException.class, () -> world.deleteCheckpoint("__fireemu_baseline__"));
                assertThrows(IllegalArgumentException.class, () -> world.clockRunDue(0));
                assertThrows(IllegalArgumentException.class, () -> world.clockRunDue(10001));
                assertThrows(IllegalArgumentException.class, () -> world.awaitIdle("runnable", -1));
                assertThrows(IllegalArgumentException.class, () -> world.awaitIdle("runnable", 601));
                assertThrows(IllegalArgumentException.class, () -> world.awaitIdle("invalid", 5));
                assertThrows(IllegalArgumentException.class, () -> world.control("GET", "http://evil.example/x", null));
            }

            String passedArgs = Files.readString(argsFile);
            assertTrue(passedArgs.contains("--clock-start\n2026-01-31T23:59:00Z"));
            assertTrue(!calls.contains("POST /v1/sessions/default/clock:freeze"));
            assertTrue(!calls.contains("POST /v1/sessions/default/clock:set"));
            assertTrue(calls.contains("POST /v1/sessions/default/clock:runDue"));
            assertTrue(calls.contains("POST /v1/sessions/default/functions:awaitIdle"));

            // FEAT-3: suite-scoped FireemuExtension detects concurrent test methods and rewinds sequential ones
            FireemuExtension sharedExt = FireemuExtension.of(opts);
            sharedExt.beforeAll(null);
            try {
                sharedExt.beforeEach(null);
                assertThrows(IllegalStateException.class, () -> sharedExt.beforeEach(null));
                sharedExt.afterEach(null);
                // Sequential second test succeeds and rewinds
                sharedExt.beforeEach(null);
                sharedExt.afterEach(null);
            } finally {
                sharedExt.afterAll(null);
            }

            // FEAT-3: perMethod FireemuExtension isolates each test method
            FireemuExtension perMethodExt = FireemuExtension.perMethod(opts);
            perMethodExt.beforeEach(null);
            try {
                assertEquals(18082, perMethodExt.world().endpoints().get("firestore").port());
            } finally {
                perMethodExt.afterEach(null);
            }
        } finally {
            server.stop(0);
        }
    }
}
