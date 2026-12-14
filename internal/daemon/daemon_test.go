package daemon

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDaemonWorkDirUsesCurrentDir(t *testing.T) {
	dir := t.TempDir()

	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chdir(orig); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	}()

	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}

	want, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := filepath.EvalSymlinks(daemonWorkDir())
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("daemonWorkDir() = %q, want current dir %q", got, want)
	}
}
