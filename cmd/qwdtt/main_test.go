package main

import (
	"bytes"
	"io"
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
	// No schema/check commands anymore; just verify basic command routing works.
	if err := run([]string{"help"}, io.Discard, io.Discard, &modules); err != nil {
		t.Fatalf("help error = %v", err)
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
