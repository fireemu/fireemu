package fireemu_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fireemu/fireemu/sdks/go/fireemu"
	"google.golang.org/grpc/metadata"
)

func testBinary(t *testing.T) string {
	t.Helper()
	if env := os.Getenv("FIREEMU_TEST_BINARY"); env != "" {
		return env
	}
	candidate, err := filepath.Abs(filepath.Join("..", "..", "..", "engine", "build", "femu_cli"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(candidate); err != nil {
		if os.Getenv("FIREEMU_REQUIRE_LIVE_TESTS") == "1" {
			t.Fatalf("live tests require a built Fireemu binary: %v", err)
		}
		t.Skipf("Fireemu binary unavailable: %v", err)
	}
	return candidate
}

func TestWorldStateRewindAndCheckpoints(t *testing.T) {
	bin := testBinary(t)
	world := fireemu.Start(t, fireemu.Options{
		BinaryPath: bin,
		Services:   []string{"firestore", "pubsub", "appcheck"},
	})
	if world.Endpoints["firestore"].Port == 0 {
		t.Fatalf("expected firestore endpoint port")
	}
	if world.Endpoints["appcheck"].Port == 0 {
		t.Fatalf("expected appcheck endpoint port")
	}

	clockOf := func() string {
		t.Helper()
		resp, err := world.ClockGet()
		if err != nil {
			t.Fatalf("ClockGet: %v", err)
		}
		clockObj := resp["clock"].(map[string]any)
		return clockObj["clock"].(string)
	}

	if _, err := world.Control("POST", "/v1/sessions/default/clock:freeze", map[string]any{}); err != nil {
		t.Fatalf("clock:freeze: %v", err)
	}
	if _, err := world.Control("POST", "/v1/sessions/default/clock:set", map[string]any{"instant": "2026-06-01T00:00:00Z", "allowBackwards": true}); err != nil {
		t.Fatalf("clock:set: %v", err)
	}
	baseCP, err := world.Checkpoint("base")
	if err != nil {
		t.Fatalf("Checkpoint base: %v", err)
	}
	baseClock := clockOf()
	if _, err := world.ClockAdvance(15 * time.Second); err != nil {
		t.Fatalf("ClockAdvance: %v", err)
	}
	cp, err := world.Checkpoint("")
	if err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}
	cpClock := clockOf()
	if cpClock == baseClock {
		t.Fatalf("expected clock to advance past %s", baseClock)
	}

	if _, err := world.ClockAdvance(30 * time.Second); err != nil {
		t.Fatalf("ClockAdvance 2: %v", err)
	}
	if err := world.Restore(cp); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if got := clockOf(); got != cpClock {
		t.Fatalf("expected restored clock %s, got %s", cpClock, got)
	}

	if err := world.DeleteCheckpoint(cp); err != nil {
		t.Fatalf("DeleteCheckpoint: %v", err)
	}
	if err := world.Restore(baseCP); err != nil {
		t.Fatalf("Restore base: %v", err)
	}
	if got := clockOf(); got != baseClock {
		t.Fatalf("expected base clock %s, got %s", baseClock, got)
	}
	if err := world.ResetState(); err != nil {
		t.Fatalf("ResetState: %v", err)
	}
}

func TestWorldKeepsTheClockOfADiscoveredConfig(t *testing.T) {
	bin := testBinary(t)
	for _, c := range []struct {
		toml string
		want string
	}{
		{"", "2026-01-01T00:00:00"},
		{"schemaVersion = 1\n\n[daemon]\nclockStart = \"2030-06-01T00:00:00Z\"\n", "2030-06-01T00:00:00"},
	} {
		dir := t.TempDir()
		if c.toml != "" {
			if err := os.WriteFile(filepath.Join(dir, "fireemu.toml"), []byte(c.toml), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		world := fireemu.Start(t, fireemu.Options{BinaryPath: bin, Services: []string{"firestore"}, WorkDir: dir})
		resp, err := world.ClockGet()
		if err != nil {
			t.Fatalf("ClockGet: %v", err)
		}
		got, _ := resp["clock"].(map[string]any)["clock"].(string)
		if !strings.HasPrefix(got, c.want) {
			t.Fatalf("fireemu.toml %q: clock %q, want it to start at %s", c.toml, got, c.want)
		}
		_ = world.Close()
	}
}

func TestFirestoreAssertions(t *testing.T) {
	t.Setenv("FIRESTORE_EMULATOR_HOST", "")
	world := fireemu.Start(t, fireemu.Options{BinaryPath: testBinary(t), Services: []string{"firestore"}, ExtraArgs: []string{"--firestore-assertion-port"}})
	ctx := metadata.AppendToOutgoingContext(context.Background(), "trace", "keep")
	clone, err := world.Clone(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer clone.Close()
	type asserts interface {
		FirestoreAssertAddress() string
		WithFirestoreAssertionBypass(context.Context) (context.Context, error)
	}
	var previous string
	for _, w := range []asserts{world, clone} {
		if !strings.HasPrefix(w.FirestoreAssertAddress(), "127.0.0.1:") {
			t.Fatal("invalid assertion address")
		}
		scoped, err := w.WithFirestoreAssertionBypass(ctx)
		if err != nil {
			t.Fatal(err)
		}
		md, ok := metadata.FromOutgoingContext(scoped)
		values := md.Get("x-fireemu-assertion-token")
		if !ok || len(values) != 1 || len(values[0]) != 64 || values[0] == previous || md.Get("trace")[0] != "keep" {
			t.Fatal("wrong assertion metadata")
		}
		if _, err := w.WithFirestoreAssertionBypass(scoped); err == nil {
			t.Fatal("duplicate metadata")
		}
		for _, env := range []map[string]string{world.Environment, clone.Environment} {
			for _, v := range env {
				if v == values[0] || v == w.FirestoreAssertAddress() {
					t.Fatal("assertion leak")
				}
			}
		}
		previous = values[0]
	}
	const key = "FIRESTORE_EMULATOR_HOST"
	parentHost, cloneHost := world.Environment[key], clone.Environment[key]
	if parentHost == "" || cloneHost == "" || parentHost == cloneHost {
		t.Fatal("expected distinct Firestore hosts")
	}
	for _, host := range []string{"", parentHost, cloneHost, "unrelated.invalid:8080"} {
		t.Setenv(key, host)
		if host == "" {
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
		for own, w := range map[string]asserts{parentHost: world, cloneHost: clone} {
			_, err := w.WithFirestoreAssertionBypass(ctx)
			if host == "" || host == own {
				if err != nil {
					t.Fatalf("host %q should allow %q: %v", host, own, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("host %q should conflict with %q: %v", host, own, err)
			}
		}
	}
	if clone.FirestoreAssertAddress() == world.FirestoreAssertAddress() {
		t.Fatal("shared listener")
	}
	if _, err := new(fireemu.World).WithFirestoreAssertionBypass(ctx); err == nil {
		t.Fatal("missing token")
	}
}
