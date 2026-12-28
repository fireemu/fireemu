package fireemu

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"
)

// CloneOptions labels a clone and optionally selects "none" or "isolate" for Functions.
type CloneOptions struct {
	Name      string `json:"name,omitempty"`
	Functions string `json:"functions,omitempty"`
}

// ClonedWorld is an isolated session owned by its parent daemon.
type ClonedWorld struct {
	ID              string
	ProjectID       string
	Environment     map[string]string
	parent, session *World
	path            string
	closeMu         sync.Mutex
}

// Clone forks the current state. Close the clone before closing its parent.
func (w *World) Clone(ctx context.Context, options ...CloneOptions) (*ClonedWorld, error) {
	var opts CloneOptions
	if len(options) > 1 {
		return nil, errors.New("expected at most one CloneOptions")
	}
	if len(options) == 1 {
		opts = options[0]
	}
	raw, err := w.control(ctx, "POST", "/v1/worlds", opts, w.client.Timeout)
	if err != nil {
		return nil, err
	}
	id, _ := raw["id"].(string)
	if id == "" || id == "." || id == ".." {
		return nil, errors.New("invalid clone descriptor: missing world ID")
	}
	path := "/v1/worlds/" + url.PathEscape(id)
	var desc struct {
		readyDescriptor
		Endpoints map[string]string `json:"endpoints"`
	}
	data, err := json.Marshal(raw)
	if err == nil {
		err = json.Unmarshal(data, &desc)
	}
	control := parseEndpoint(desc.Endpoints["control"])
	if err != nil || desc.ControlToken == "" || control.Host == "" || !(strings.HasPrefix(control.URL, "http://") || strings.HasPrefix(control.URL, "https://")) {
		_, cleanup := w.Control("DELETE", path, nil)
		return nil, errors.Join(errors.New("invalid clone descriptor returned by /v1/worlds"), err, cleanup)
	}
	desc.ControlURL = control.URL
	if desc.ProjectID == "" {
		desc.ProjectID = w.ProjectID
	}
	eps := decodeEndpoints(&desc.readyDescriptor)
	for service, addr := range desc.Endpoints {
		if addr != "" {
			eps[service] = parseEndpoint(addr)
		}
	}
	session := &World{client: w.client, controlURL: control.URL, controlToken: desc.ControlToken,
		assertionToken: desc.AssertionToken, assertHost: desc.FirestoreAssertHost, Environment: desc.Environment, Endpoints: eps, parent: w}
	c := &ClonedWorld{ID: id, ProjectID: desc.ProjectID, Environment: desc.Environment, parent: w, session: session, path: path}
	if err = session.rebaseline(ctx); err != nil {
		return nil, errors.Join(err, c.Close())
	}
	return c, nil
}

// FirestoreAssertAddress returns the clone's read-only host:port, or "" when disabled.
func (c *ClonedWorld) FirestoreAssertAddress() string { return c.session.FirestoreAssertAddress() }

// WithFirestoreAssertionBypass scopes a read to this clone's main Firestore endpoint.
func (c *ClonedWorld) WithFirestoreAssertionBypass(ctx context.Context) (context.Context, error) {
	return c.session.WithFirestoreAssertionBypass(ctx)
}

// Endpoints returns the clone's service addresses.
func (c *ClonedWorld) Endpoints() map[string]Endpoint { return c.session.Endpoints }

// Close releases the clone via its parent. Failed requests may be retried.
func (c *ClonedWorld) Close() error {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.session.isClosed() {
		return nil
	}
	if !c.parent.isClosed() {
		if _, err := c.parent.Control("DELETE", c.path, nil); err != nil && !c.parent.isClosed() {
			return err
		}
	}
	c.session.mu.Lock()
	c.session.closed = true
	c.session.mu.Unlock()
	return nil
}

// Control sends a request to the clone's own control endpoint.
func (c *ClonedWorld) Control(ctx context.Context, method, path string, body any) (map[string]any, error) {
	return c.session.control(ctx, method, path, body, c.session.client.Timeout)
}

// AwaitIdle waits until scheduled/background Functions work settles.
func (c *ClonedWorld) AwaitIdle(ctx context.Context, scope string, timeoutSeconds int) (map[string]any, error) {
	return c.AwaitIdleWithOptions(ctx, scope, timeoutSeconds, AwaitIdleOptions{})
}

// AwaitIdleWithOptions optionally reports new dead letters and task failures in the clone.
func (c *ClonedWorld) AwaitIdleWithOptions(ctx context.Context, scope string, timeoutSeconds int, opts AwaitIdleOptions) (map[string]any, error) {
	return c.session.awaitIdle(ctx, scope, timeoutSeconds, opts)
}

// ResetState rewinds in-memory emulator state and virtual clock to the startup baseline.
func (c *ClonedWorld) ResetState(ctx context.Context) error {
	return c.session.resetState(ctx)
}

// Rebaseline atomically recaptures the startup baseline snapshot after suite-level setup.
func (c *ClonedWorld) Rebaseline(ctx context.Context) error {
	return c.session.rebaseline(ctx)
}

// Checkpoint captures a named in-memory snapshot (auto-named when empty) and returns its name.
func (c *ClonedWorld) Checkpoint(ctx context.Context, names ...string) (string, error) {
	if len(names) > 1 {
		return "", errors.New("expected at most one checkpoint name")
	}
	name := ""
	if len(names) == 1 {
		name = names[0]
	}
	return c.session.checkpoint(ctx, name)
}

// Restore rewinds emulator state to a previously captured checkpoint.
func (c *ClonedWorld) Restore(ctx context.Context, name string) error {
	return c.session.restore(ctx, name)
}

// DeleteCheckpoint removes a named checkpoint to free session snapshot budget.
func (c *ClonedWorld) DeleteCheckpoint(ctx context.Context, name string) error {
	return c.session.deleteCheckpoint(ctx, name)
}

// ClockGet returns the default session's current clock state.
func (c *ClonedWorld) ClockGet(ctx context.Context) (map[string]any, error) {
	return c.session.clockGet(ctx)
}

// ClockFreeze freezes the virtual clock.
func (c *ClonedWorld) ClockFreeze(ctx context.Context) (map[string]any, error) {
	return c.session.clockFreeze(ctx)
}

// ClockResume resumes the virtual clock.
func (c *ClonedWorld) ClockResume(ctx context.Context) (map[string]any, error) {
	return c.session.clockResume(ctx)
}

// ClockSet sets the virtual clock to an RFC3339 instant.
func (c *ClonedWorld) ClockSet(ctx context.Context, instant string, allowBackwards bool) (map[string]any, error) {
	return c.session.clockSet(ctx, instant, allowBackwards)
}

// ClockAdvance advances the virtual clock by d.
func (c *ClonedWorld) ClockAdvance(ctx context.Context, d time.Duration) (map[string]any, error) {
	return c.session.clockAdvance(ctx, d)
}

// ClockAdvanceTo advances the virtual clock forward to an RFC3339 instant.
func (c *ClonedWorld) ClockAdvanceTo(ctx context.Context, instant string) (map[string]any, error) {
	return c.session.clockAdvanceTo(ctx, instant)
}

// ClockRunDue runs up to budget due virtual timers in the Functions runner (1..10000).
func (c *ClonedWorld) ClockRunDue(ctx context.Context, budget int) (map[string]any, error) {
	return c.session.clockRunDue(ctx, budget)
}
