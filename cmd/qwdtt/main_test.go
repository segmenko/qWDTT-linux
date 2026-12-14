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

func TestCommandHelp(t *testing.T) {
	cases := []struct {
		args  []string
		extra string
	}{
		{[]string{"help", "add"}, ""},
		{[]string{"help", "con"}, "-workers"},
		{[]string{"add", "help"}, ""},
		{[]string{"connect", "--help"}, "-socks-port"},
		{[]string{"list", "-h"}, "-no-ip"},
		{[]string{"bl", "help"}, "Commands:"},
		{[]string{"bl", "help", "add"}, "-r, --reload"},
		{[]string{"bl", "ls", "-h"}, "qwdtt bl list"},
		{[]string{"subscription", "help"}, "Commands:"},
		{[]string{"subscription", "help", "update"}, "-y, --yes"},
		{[]string{"subscription", "upd", "-h"}, "qwdtt subscription update"},
	}
	for _, tc := range cases {
		var out bytes.Buffer
		if err := run(tc.args, &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		got := out.String()
		if !strings.Contains(got, "Usage:") || !strings.Contains(got, "Examples:") {
			t.Fatalf("%v: output = %q", tc.args, got)
		}
		if tc.extra != "" && !strings.Contains(got, tc.extra) {
			t.Fatalf("%v: output = %q, want %q", tc.args, got, tc.extra)
		}
	}
}

func TestCommandHelpUnknown(t *testing.T) {
	if err := run([]string{"help", "nope"}, io.Discard, io.Discard); err == nil {
		t.Fatal("want error for unknown help target")
	}
}

func TestSubscriptionUnknownSubcommand(t *testing.T) {
	err := run([]string{"subscription", "bogus"}, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "qwdtt subscription help") {
		t.Fatalf("err = %v, want hint with 'qwdtt subscription help'", err)
	}
}
