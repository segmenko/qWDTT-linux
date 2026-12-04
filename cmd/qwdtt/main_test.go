package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qwdtt/qwdtt/pkg/qwdtt"
	"github.com/qwdtt/qwdtt/registry"
)

func TestCommands(t *testing.T) {
	var modules registry.Modules
	modules.Transports.MustRegister("stub", registry.Definition[qwdtt.Transport]{
		APIVersion:   qwdtt.APIVersion,
		ConfigSchema: []byte(`{"type":"object","additionalProperties":false}`),
	})
	for _, args := range [][]string{{"schema"}, {"schema", "transport", "stub"}} {
		var out bytes.Buffer
		if err := run(args, &out, io.Discard, &modules); err != nil || !json.Valid(out.Bytes()) {
			t.Fatalf("%v: output %q, error %v", args, out.String(), err)
		}
	}
	file := filepath.Join(t.TempDir(), "server.yaml")
	cfg := `schema_version: 1
listeners: [{type: stub, name: main}]
auth: {crypto_profile: hybrid, private_key_file: server.key}
`
	if err := os.WriteFile(file, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"check", file}, io.Discard, io.Discard, &modules); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"check", file}, io.Discard, io.Discard, &registry.Modules{}); err == nil || !strings.Contains(err.Error(), "unknown module") {
		t.Fatalf("check error = %v, want unknown module", err)
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out, io.Discard, &registry.Default); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "v1.1.9") {
		t.Fatalf("version output = %q, want v1.1.9", out.String())
	}
}
