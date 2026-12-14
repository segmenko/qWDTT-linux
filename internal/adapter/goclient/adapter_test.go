package goclient

import (
	"os"
	"path/filepath"
	"testing"
)

func TestChildWorkDir(t *testing.T) {
	base := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", base)

	want := filepath.Join(base, "qwdtt")
	got := childWorkDir()
	if got != want {
		t.Fatalf("childWorkDir() = %q, want %q", got, want)
	}
	st, err := os.Stat(got)
	if err != nil || !st.IsDir() {
		t.Fatalf("childWorkDir() %q not a directory: %v", got, err)
	}
}
