package fireemu

import (
	"bytes"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticWorlds(t *testing.T) {
	dir := t.TempDir()
	capture, err := os.CreateTemp(dir, "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer capture.Close()
	old := os.Stderr
	os.Stderr = capture
	defer func() { os.Stderr = old }()
	run := func(name string) error {
		bin := filepath.Join(dir, name)
		if err := os.WriteFile(bin, []byte(`#!/usr/bin/env python3
import http.server, json, os, signal, sys
from pathlib import Path

signal.signal(signal.SIGINT, signal.SIG_DFL)

def emit(data):
    os.write(2, data)

emit(b'fireemu up\nREADY\n\nprefix warning: hidden\nwarn')
emit(b'ing: start\n')
if sys.argv[0].endswith('fail'):
    emit(b'fatal detail')
    import subprocess
    root = Path(sys.argv[sys.argv.index('--ready-file') + 1]).parent
    subprocess.Popen([sys.executable, '-c',
        'import os,sys,time\nfor _ in range(300):\n if not os.path.isdir(sys.argv[1]): break\n time.sleep(.02)', str(root)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    sys.exit(2)

emit(b'no')

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        emit(b'te: late\r\n')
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
`), 0700); err != nil {
			return err
		}
		w, err := New(Options{BinaryPath: bin})
		if err != nil {
			return err
		}
		return w.Close()
	}
	done := make(chan error, 2)
	for _, name := range []string{"one", "two"} {
		go func(n string) { done <- run(n) }(name)
	}
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	out, err := os.ReadFile(capture.Name())
	if err != nil {
		t.Fatal(err)
	}
	remaining := string(out)
	for _, line := range []string{"warning: start\n", "note: late\r\n", "warning: tail\n"} {
		if strings.Count(remaining, line) != 2 {
			t.Errorf("unexpected stderr %q", out)
		}
		remaining = strings.ReplaceAll(remaining, line, "")
	}
	if remaining != "" {
		t.Errorf("extra %q", remaining)
	}
	start := time.Now()
	if err := run("fail"); err == nil || !strings.Contains(err.Error(), "fireemu up") || !strings.Contains(err.Error(), "fatal detail") {
		t.Errorf("failure: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 1800*time.Millisecond || elapsed >= 4*time.Second {
		t.Fatalf("unexpected stderr wait: %v", elapsed)
	}
}

func TestDiagnosticChunks(t *testing.T) {
	rng := rand.New(rand.NewSource(41))
	for _, prefix := range []string{"warning:", "note:", "info warning:", " Warning:", "note"} {
		for _, ending := range []string{"\n", "\r\n", ""} {
			line := prefix + strings.Repeat("界", 24000)
			raw := "READY\n" + line + ending
			for _, size := range []int{1, 0, len(raw)} {
				var out bytes.Buffer
				d := diagnostics{output: &out}
				for rest := []byte(raw); len(rest) > 0; {
					n := size
					if n == 0 {
						n = rng.Intn(1024) + 1
					}
					if n > len(rest) {
						n = len(rest)
					}
					d.Write(rest[:n])
					rest = rest[n:]
				}
				d.finish()
				want := ""
				if prefix == "warning:" || prefix == "note:" {
					want = line + ending
					if ending == "" {
						want += "\n"
					}
				}
				if out.String() != want {
					t.Fatalf("%q %q size %d: got %d bytes", prefix, ending, size, out.Len())
				}
			}
		}
	}
}

func TestDiagnosticBounds(t *testing.T) {
	var out bytes.Buffer
	d := diagnostics{output: &out}
	d.Write([]byte("ign"))
	d.Write([]byte("ored:warning: hidden"))
	if len(d.pending) != 8 {
		t.Fatalf("retained %d bytes of non-diagnostic", len(d.pending))
	}
	d.Write([]byte("\nwarning:"))
	d.Write(bytes.Repeat([]byte("x"), 2<<20))
	d.Write([]byte("end\nnote: next"))
	d.finish()
	want := "warning:" + strings.Repeat("x", (128<<10)-8) + "\nnote: next\n"
	if out.String() != want || len(d.message()) != 1<<20 {
		t.Fatalf("forwarded %d bytes, logged %d", out.Len(), len(d.message()))
	}
}
