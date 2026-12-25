package fireemu_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fireemu/fireemu/sdks/go/fireemu"
)

func TestParallelClones(t *testing.T) {
	w := fireemu.Start(t, fireemu.Options{BinaryPath: testBinary(t), Services: []string{"database"}})
	ctx := context.Background()
	value := func(t *testing.T, ep fireemu.Endpoint, n int) int {
		t.Helper()
		method, body := "GET", ""
		if n != 0 {
			method, body = "PUT", strconv.Itoa(n)
		}
		req, err := http.NewRequest(method, ep.URL+"/seed.json?ns="+w.ProjectID+"-default-rtdb", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer owner")
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var got int
		if err = json.NewDecoder(resp.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	root := w.Endpoints["database"]
	value(t, root, 1)
	var children [2]*fireemu.ClonedWorld
	t.Run("writes", func(t *testing.T) {
		for i := range children {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				c, err := w.Clone(ctx)
				if err != nil {
					t.Fatal(err)
				}
				children[i] = c
				ep := c.Endpoints()["database"]
				if value(t, ep, 0) != 1 {
					t.Fatal("missing seed")
				}
				value(t, ep, i+2)
			})
		}
	})
	for i, c := range children {
		if c == nil {
			continue
		}
		ep := c.Endpoints()["database"]
		if value(t, ep, 0) != i+2 {
			t.Error("shared write")
		}
		cp, err := c.Checkpoint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.ResetState(ctx); err != nil || value(t, ep, 0) != 1 {
			t.Fatal("reset", err)
		}
		if err = c.Restore(ctx, cp); err != nil || value(t, ep, 0) != i+2 {
			t.Fatal("restore", err)
		}
		if _, err = c.AwaitIdle(ctx, "runnable", 5); err != nil {
			t.Fatal(err)
		}
		if err = c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	list, err := w.Control("GET", "/v1/worlds", nil)
	worlds, ok := list["worlds"].([]any)
	if err != nil || !ok || len(worlds) != 0 || value(t, root, 0) != 1 {
		t.Fatal("cleanup or isolation failed", err)
	}
}
