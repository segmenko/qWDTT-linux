//go:build linux

package connect

import (
	"testing"

	"github.com/qwdtt/qwdtt/internal/daemon"
)

func TestDaemonStateWriterTransitions(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	w := &daemonStateWriter{profile: "autoswitch", mode: "raw", socksPort: 9050}
	prev := activeDaemonState.Load()
	activeDaemonState.Store(w)
	defer activeDaemonState.Store(prev)

	read := func(wantPhase daemon.DaemonPhase, wantCurrent string, wantSeq uint64) {
		t.Helper()
		st, err := daemon.ReadState("autoswitch")
		if err != nil {
			t.Fatal(err)
		}
		if st.Phase != wantPhase || st.CurrentProfile != wantCurrent || st.Seq != wantSeq {
			t.Fatalf("state = %+v, want phase=%s current=%q seq=%d", st, wantPhase, wantCurrent, wantSeq)
		}
		if st.Profile != "autoswitch" || st.Mode != "raw" || st.PID <= 0 {
			t.Fatalf("bad identity fields: %+v", st)
		}
	}

	w.write(daemon.PhaseStarting, "")
	read(daemon.PhaseStarting, "", 1)

	w.write(daemon.PhaseConnecting, "")
	read(daemon.PhaseConnecting, "", 2)

	w.write(daemon.PhaseRunning, "finlyandiya-1")
	read(daemon.PhaseRunning, "finlyandiya-1", 3)

	// Следующая попытка: current обязан очиститься на Connecting.
	writeDaemonState(daemon.PhaseConnecting, "")
	read(daemon.PhaseConnecting, "", 4)
}

func TestAutoswitchCurrentFromState(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())

	w := &daemonStateWriter{profile: "autoswitch", mode: "raw"}
	prev := activeDaemonState.Load()
	activeDaemonState.Store(w)
	defer activeDaemonState.Store(prev)

	if got := autoswitchCurrentFromState(); got != "" {
		t.Fatalf("before any write: %q, want empty", got)
	}
	w.write(daemon.PhaseRunning, "germaniya-2")
	if got := autoswitchCurrentFromState(); got != "germaniya-2" {
		t.Fatalf("after running: %q, want germaniya-2", got)
	}
	w.write(daemon.PhaseConnecting, "")
	if got := autoswitchCurrentFromState(); got != "" {
		t.Fatalf("after connecting: %q, want empty (current cleared)", got)
	}
}
