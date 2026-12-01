package fireemu_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fireemu/fireemu/sdks/go/fireemu"
)

func TestWorldMockDaemonParity(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("requires POSIX shell for mock daemon")
	}

	var mu sync.Mutex
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"idle":true}`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	mockBin := filepath.Join(dir, "fireemu")
	descTemplate, _ := json.Marshal(map[string]any{
		"schemaVersion": 1,
		"pid":           0,
		"projectId":     "demo-mock",
		"controlUrl":    srv.URL,
		"controlToken":  "mock-token",
		"environment": map[string]string{
			"FIRESTORE_EMULATOR_HOST": "127.0.0.1:18081",
			"GCLOUD_PROJECT":          "demo-mock",
		},
	})
	// Shell script extracts --ready-file, writes descriptor with its own $$, and waits for stdin EOF.
	script := "#!/bin/sh\n" +
		"ready=\"\"\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--ready-file\" ]; then ready=\"$2\"; shift 2; continue; fi\n" +
		"  shift\n" +
		"done\n" +
		"printf '%s' '" + strings.ReplaceAll(string(descTemplate), `"pid":0`, `"pid":'$$'`) + "' > \"$ready\"\n" +
		"cat >/dev/null\n"
	if err := os.WriteFile(mockBin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	world := fireemu.Start(t, fireemu.Options{
		BinaryPath:        mockBin,
		ProjectID:         "demo-mock",
		Services:          []string{"firestore"},
		ClockStart:        "2026-01-31T23:59:00Z",
		NoConfigDiscovery: true,
	})
	if world.Endpoints["firestore"].Port != 18081 {
		t.Fatalf("expected firestore port 18081, got %d", world.Endpoints["firestore"].Port)
	}

	world.SetEnv(t)
	if got := os.Getenv("FIRESTORE_EMULATOR_HOST"); got != "127.0.0.1:18081" {
		t.Fatalf("SetEnv did not apply FIRESTORE_EMULATOR_HOST: got %q", got)
	}

	if err := world.Rebaseline(); err != nil {
		t.Fatalf("Rebaseline: %v", err)
	}
	if _, err := world.ClockRunDue(50); err != nil {
		t.Fatalf("ClockRunDue: %v", err)
	}
	if _, err := world.AwaitIdle("runnable", 10); err != nil {
		t.Fatalf("AwaitIdle: %v", err)
	}
	if _, err := world.ClockAdvance(5 * time.Second); err != nil {
		t.Fatalf("ClockAdvance: %v", err)
	}
	out, err := world.Run(context.Background(), "/bin/sh", "-c", "printf '%s' \"$FIRESTORE_EMULATOR_HOST\"")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if string(out) != "127.0.0.1:18081" {
		t.Fatalf("Run env mismatch: got %q", string(out))
	}

	if _, err := world.ClockRunDue(0); err == nil {
		t.Fatalf("expected error for budget=0")
	}
	if _, err := world.AwaitIdle("bad", 10); err == nil {
		t.Fatalf("expected error for invalid scope")
	}

	mu.Lock()
	joined := strings.Join(paths, "\n")
	mu.Unlock()
	for _, want := range []string{
		"POST /v1/sessions/default/clock:freeze",
		"POST /v1/sessions/default/clock:set",
		"POST /v1/sessions/default/functions:runDueTimers",
		"POST /v1/sessions/default/functions:awaitIdle",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected control call %q in:\n%s", want, joined)
		}
	}
}
