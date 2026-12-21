// Command conformance-oracle-go decodes HPACK header blocks with golang.org/x/net/http2/hpack, an implementation
// independent of both the C decoder and h2, for test/conformance/compare_hpack.py.
//
// Each file named on stdin (one path per line) holds the header blocks of one connection, one block per line in hex.
// For each file it prints one JSON line {"file": <path>, "ok": true, "value": [<block>, ...]} where each block is
// {"fields": [[name_hex, value_hex], ...]} in wire order, or {"error": "connection"} for a decoding error, after which
// the file stops. The table limit is 4096 bytes, the SETTINGS_HEADER_TABLE_SIZE the server advertises, unless the
// file starts with a line `table N`. A line `-` is an empty block.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"golang.org/x/net/http2/hpack"
)

type block struct {
	Fields *[][2]string `json:"fields,omitempty"`
	Error  string      `json:"error,omitempty"`
}

func decodeFile(path string) ([]block, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := hpack.NewDecoder(4096, nil)
	out := []block{}
	first := true
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if size, ok := strings.CutPrefix(line, "table "); ok && first {
			n, err := strconv.ParseUint(size, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", path, err)
			}
			dec = hpack.NewDecoder(uint32(n), nil)
			first = false
			continue
		}
		first = false
		if line == "-" {
			line = ""
		}
		raw, err := hex.DecodeString(line)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
		fields, err := dec.DecodeFull(raw)
		if err != nil {
			out = append(out, block{Error: "connection"})
			break
		}
		list := [][2]string{}
		for _, f := range fields {
			list = append(list, [2]string{hex.EncodeToString([]byte(f.Name)), hex.EncodeToString([]byte(f.Value))})
		}
		out = append(out, block{Fields: &list})
	}
	return out, nil
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	enc := json.NewEncoder(w)
	for in.Scan() {
		path := strings.TrimSpace(in.Text())
		if path == "" {
			continue
		}
		blocks, err := decodeFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if err := enc.Encode(map[string]any{"file": path, "ok": true, "value": blocks}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
}
