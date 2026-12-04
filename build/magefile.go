//go:build mage

package main

import "github.com/magefile/mage/sh"

var Default = Build

// Build compiles qWDTT into bin/.
func Build() error {
	return sh.RunV("go", "build", "-C", "..", "-trimpath", "-ldflags", "-s -w", "-o", "bin/qwdtt", "./cmd/qwdtt")
}
