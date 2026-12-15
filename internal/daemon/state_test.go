//go:build linux

package daemon

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestCmdlineBelongsToDaemon(t *testing.T) {
	cases := []struct {
		name    string
		cmdline string
		profile string
		want    bool
	}{
		{"regular positional", "qwdtt\x00con\x00finlyandiya-1\x00--mode\x00raw\x00", "finlyandiya-1", true},
		{"regular other profile", "qwdtt\x00con\x00finlyandiya-1\x00--mode\x00raw\x00", "germaniya-2", false},
		{"autoswitch long", "qwdtt\x00con\x00--auto-switch\x00--mode\x00raw\x00", "autoswitch", true},
		{"autoswitch short with start profile", "qwdtt\x00con\x00finlyandiya-1\x00-auto-switch\x00", "autoswitch", true},
		{"autoswitch daemon is not regular profile", "qwdtt\x00con\x00finlyandiya-1\x00-auto-switch\x00", "finlyandiya-1", false},
		{"child never daemon", "qwdtt\x00__GO_CLIENT_CHILD__\x00finlyandiya-1\x00", "finlyandiya-1", false},
		{"child never autoswitch", "qwdtt\x00__GO_CLIENT_CHILD__\x00-auto-switch\x00", "autoswitch", false},
		{"short name substring in token", "qwdtt\x00con\x00hzx1\x00", "hz", false},
		{"short name as token", "qwdtt\x00con\x00hz\x00", "hz", true},
		{"profile name inside path token", "qwdtt\x00con\x00-bl-file\x00/home/u/finlyandiya-1.json\x00", "finlyandiya-1", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := cmdlineBelongsToDaemon([]byte(tc.cmdline), tc.profile); got != tc.want {
				t.Fatalf("cmdlineBelongsToDaemon(%q) = %v, want %v", tc.profile, got, tc.want)
			}
		})
	}
}

func TestWriteReadRemoveState(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	want := DaemonState{PID: 4242, Profile: "autoswitch", Mode: "raw", Phase: PhaseRunning, CurrentProfile: "finlyandiya-1", Seq: 7}
	if err := WriteState(want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadState("autoswitch")
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != want.PID || got.Profile != want.Profile || got.Mode != want.Mode ||
		got.Phase != want.Phase || got.CurrentProfile != want.CurrentProfile || got.Seq != want.Seq {
		t.Fatalf("ReadState = %+v, want %+v", got, want)
	}

	// Атомарность: временных файлов не остаётся.
	entries, err := os.ReadDir(PidFilesDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".state-tmp-") {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}

	RemoveState("autoswitch")
	if _, err := ReadState("autoswitch"); err == nil {
		t.Fatal("ReadState after RemoveState: want error")
	}
	// Идемпотентность.
	RemoveState("autoswitch")
}

func startFakeDaemon(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	cmd := exec.Command(sleepPath, "30")
	cmd.Args = append([]string{"qwdtt", "con"}, args...)
	cmd.Args = append(cmd.Args, "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	return cmd
}

func TestResolveState(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	if got := ResolveState("ghost"); got.Status != StatusAbsent {
		t.Fatalf("absent: status = %v, want Absent", got.Status)
	}

	// Мёртвый PID в снимке → Stale, но снимок доступен orphan-cleanup'у.
	if err := WriteState(DaemonState{PID: 2147483647, Profile: "prof1", Mode: "raw", Phase: PhaseRunning, CurrentProfile: "prof1"}); err != nil {
		t.Fatal(err)
	}
	got := ResolveState("prof1")
	if got.Status != StatusStale || got.State == nil || got.State.CurrentProfile != "prof1" {
		t.Fatalf("stale: = %+v, want Stale with state", got)
	}
	RemoveState("prof1")

	// Legacy: pidfile живого чужого cmdline нет, только pidfile.
	fake := startFakeDaemon(t, "prof1")
	if err := os.WriteFile(PidFilePath("prof1"), []byte(strconv.Itoa(fake.Process.Pid)), 0o644); err != nil {
		t.Fatal(err)
	}
	got = ResolveState("prof1")
	if got.Status != StatusLegacy || got.PID != fake.Process.Pid {
		t.Fatalf("legacy: = %+v, want Legacy pid=%d", got, fake.Process.Pid)
	}

	// Live: снимок того же процесса.
	if err := WriteState(DaemonState{PID: fake.Process.Pid, Profile: "prof1", Mode: "raw", Phase: PhaseConnecting}); err != nil {
		t.Fatal(err)
	}
	got = ResolveState("prof1")
	if got.Status != StatusLive || got.State == nil || got.State.Phase != PhaseConnecting {
		t.Fatalf("live: = %+v, want Live connecting", got)
	}

	// Чужой PID в снимке (cmdline другого профиля) → не Live.
	if err := WriteState(DaemonState{PID: fake.Process.Pid, Profile: "other", Mode: "raw", Phase: PhaseRunning}); err != nil {
		t.Fatal(err)
	}
	if got := ResolveState("other"); got.Status == StatusLive {
		t.Fatalf("wrong owner: status = Live, want not Live")
	}
}

func TestKernelLockContention(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	release1, ok, err := AcquireKernelLock()
	if err != nil || !ok {
		t.Fatalf("first acquire: ok=%v err=%v", ok, err)
	}
	release2, ok2, err := AcquireKernelLock()
	if err != nil || ok2 {
		t.Fatalf("second acquire while held: ok=%v err=%v, want not acquired", ok2, err)
	}
	if release2 != nil {
		t.Fatal("second acquire returned release func")
	}

	release1()
	release1() // идемпотентно

	release3, ok3, err := AcquireKernelLock()
	if err != nil || !ok3 {
		t.Fatalf("acquire after release: ok=%v err=%v", ok3, err)
	}
	release3()
}
