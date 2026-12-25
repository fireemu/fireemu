package fireemu

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCloneProtocol(t *testing.T) {
	deletes := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := "parent"
		switch r.Method + " " + r.URL.EscapedPath() {
		case "POST /v1/worlds":
			var opts map[string]string
			if json.NewDecoder(r.Body).Decode(&opts) != nil || opts["functions"] != "none" || opts["name"] != "suite" {
				t.Error(opts)
			}
			json.NewEncoder(w).Encode(map[string]any{"id": "a/b", "controlToken": "child", "endpoints": map[string]string{"control": r.Host, "auth": "localhost:4567"}})
		case "POST /v1/sessions/default/snapshots":
			token = "child"
		case "DELETE /v1/worlds/a%2Fb":
			deletes++
			if deletes == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		default:
			t.Error(r.URL)
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("wrong credential")
		}
	}))
	defer server.Close()
	parent := &World{controlURL: server.URL, controlToken: "parent", client: server.Client()}
	c, err := parent.Clone(context.Background(), CloneOptions{Name: "suite", Functions: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if c.Endpoints()["auth"].Port != 4567 {
		t.Fatal(c.Endpoints())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = c.ClockGet(ctx); err == nil {
		t.Error("ignored cancellation")
	}
	if c.Close() == nil {
		t.Fatal("expected failed delete")
	}
	if c.Close() != nil || c.Close() != nil || deletes != 2 {
		t.Fatal("expected one retry")
	}
	if _, err = c.ClockGet(context.Background()); err == nil {
		t.Error("closed clone accepted request")
	}
}

func TestCloneParentClosed(t *testing.T) {
	parent := &World{closed: true}
	c := &ClonedWorld{parent: parent, session: &World{parent: parent, client: &http.Client{}}}
	if _, err := c.ClockGet(context.Background()); err == nil {
		t.Fatal("parent closed")
	}
	if err := c.Close(); err != nil || !c.session.isClosed() {
		t.Fatal("clone still open", err)
	}
}

func TestCloneParentExitsDuringDelete(t *testing.T) {
	parent := &World{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parent.mu.Lock()
		parent.closed = true
		parent.mu.Unlock()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	parent.controlURL = server.URL
	parent.client = server.Client()
	child := &ClonedWorld{parent: parent, session: &World{parent: parent}, path: "/v1/worlds/w1"}
	if err := child.Close(); err != nil || !child.session.isClosed() {
		t.Fatal("parent exit should release clone", err)
	}
}

func TestCloneConcurrentBaseline(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("{}"))
	}))
	defer server.Close()
	parent := &World{}
	child := &ClonedWorld{parent: parent, session: &World{parent: parent, client: server.Client(), controlURL: server.URL, hasBaseline: true}}
	done := make(chan error, 2)
	for _, op := range []func(context.Context) error{child.ResetState, child.Rebaseline} {
		go func(run func(context.Context) error) {
			for i := 0; i < 20; i++ {
				if err := run(context.Background()); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}(op)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
}
