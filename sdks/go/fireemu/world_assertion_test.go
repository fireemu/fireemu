package fireemu

import (
	"context"
	"strings"
	"testing"
)

func TestFirestoreAssertionHost(t *testing.T) {
	const key = "FIRESTORE_EMULATOR_HOST"
	const main = "127.0.0.1:8080"
	w := World{Environment: map[string]string{key: main}, assertHost: "127.0.0.1:8081", assertionToken: "test-token"}
	for _, host := range []string{"", main, w.assertHost, "127.0.0.1:8082"} {
		t.Setenv(key, host)
		ctx, err := w.WithFirestoreAssertionBypass(context.Background())
		if host == "" || host == main {
			if err != nil || ctx == nil {
				t.Fatalf("host %q should allow assertion metadata: %v", host, err)
			}
		} else if ctx != nil || err == nil || !strings.Contains(err.Error(), key) {
			t.Fatalf("expected a host conflict for %q", host)
		}
	}
}
