package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	// Verify basic command routing works.
	if err := run([]string{"help"}, io.Discard, io.Discard); err != nil {
		t.Fatalf("help error = %v", err)
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"version"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "v1.5.1") {
		t.Fatalf("version output = %q, want v1.5.1", out.String())
	}
}
