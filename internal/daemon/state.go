//go:build linux

package daemon

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DaemonPhase — фаза жизненного цикла демона. Единственный писатель снимка
// состояния — сам демон-ребёнок; читатели (ls/sw/discon/bl) не выводят фазу
// из косвенных признаков, а берут её из DaemonState (см. ResolveState).
type DaemonPhase string

const (
	PhaseStarting   DaemonPhase = "starting"
	PhaseConnecting DaemonPhase = "connecting"
	PhaseRunning    DaemonPhase = "running"
	PhaseStopping   DaemonPhase = "stopping"
)

// DaemonState — снимок состояния одного демона в runtime-каталоге
// (qwdtt-<profile>.state.json). Живёт только сессию: каталог runtime
// чистится при перезагрузке, stale-файл после SIGKILL отсекается
// проверкой живости PID в ResolveState.
type DaemonState struct {
	PID            int         `json:"pid"`
	Profile        string      `json:"profile"`
	Mode           string      `json:"mode"`
	Phase          DaemonPhase `json:"phase"`
	CurrentProfile string      `json:"current,omitempty"`
	SocksPort      int         `json:"socks_port,omitempty"`
	Seq            uint64      `json:"seq"`
	UpdatedAt      time.Time   `json:"updated_at"`
}

// StateFilePath — путь снимка состояния демона.
func StateFilePath(profile string) string {
	return filepath.Join(PidFilesDir(), "qwdtt-"+profile+".state.json")
}

// WriteState атомарно записывает снимок состояния (tmp в том же каталоге +
// rename): читатель видит либо старый, либо новый снимок целиком.
func WriteState(st DaemonState) error {
	dir := PidFilesDir()
	tmp, err := os.CreateTemp(dir, ".state-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op после успешного rename

	data, err := json.Marshal(st)
	if err != nil {
		tmp.Close()
		return fmt.Errorf("marshal daemon state: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write daemon state: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return fmt.Errorf("chmod daemon state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close daemon state: %w", err)
	}
	if err := os.Rename(tmpName, StateFilePath(st.Profile)); err != nil {
		return fmt.Errorf("replace daemon state: %w", err)
	}
	return nil
}

// ReadState читает снимок состояния; ошибка — файл отсутствует/битый.
func ReadState(profile string) (*DaemonState, error) {
	data, err := os.ReadFile(StateFilePath(profile))
	if err != nil {
		return nil, err
	}
	var st DaemonState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse daemon state %s: %w", StateFilePath(profile), err)
	}
	return &st, nil
}

// RemoveState удаляет снимок состояния (идемпотентно).
func RemoveState(profile string) {
	_ = os.Remove(StateFilePath(profile))
}

// ResolvedStatus — результат разрешения состояния демона одним местом.
type ResolvedStatus int

const (
	// StatusAbsent — демона нет (нет ни state, ни живого pidfile).
	StatusAbsent ResolvedStatus = iota
	// StatusStale — следы демона есть, но PID мёртв или принадлежит другому процессу.
	StatusStale
	// StatusLegacy — старый демон без state-файла: PID жив и принадлежит демону,
	// фазу по снимку узнать нельзя.
	StatusLegacy
	// StatusLive — демон жив, снимок доверенный.
	StatusLive
)

// ResolvedState — разрешение состояния одного демона. PID заполнен, когда
// удалось надёжно определить процесс (Live/Legacy, для Stale — если известен).
type ResolvedState struct {
	Status ResolvedStatus
	State  *DaemonState
	PID    int
}

// cmdlineBelongsToDaemon определяет по токенам /proc/<pid>/cmdline,
// является ли процесс демоном именно этого профиля. Токен-матч вместо
// подстроки: короткое имя профиля не матчится внутри чужих аргументов,
// а go_client-ребёнок (токен ChildArg) демоном не считается никогда.
func cmdlineBelongsToDaemon(cmdline []byte, profile string) bool {
	tokens := strings.Split(string(cmdline), "\x00")
	isAutoswitch := false
	for _, tok := range tokens {
		if tok == "__GO_CLIENT_CHILD__" { // goclient.ChildArg
			return false
		}
		if tok == "-auto-switch" || tok == "--auto-switch" {
			isAutoswitch = true
		}
	}
	if profile == "autoswitch" {
		return isAutoswitch
	}
	if isAutoswitch {
		return false
	}
	for _, tok := range tokens {
		if tok == profile {
			return true
		}
	}
	return false
}

func pidBelongsToDaemon(pid int, profile string) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	return cmdlineBelongsToDaemon(data, profile)
}

// ResolveState — единственная точка разрешения состояния демона для
// читателей: state-файл первичен, pidfile — только фолбэк для демонов
// старого формата. Pgrep-подстроковых догадок здесь нет.
func ResolveState(profile string) ResolvedState {
	if st, err := ReadState(profile); err == nil && st != nil {
		if st.PID > 0 && isProcessAlive(st.PID) && pidBelongsToDaemon(st.PID, profile) {
			return ResolvedState{Status: StatusLive, State: st, PID: st.PID}
		}
		// State отдаём и при Stale: orphan-cleanup при disconnect вправе
		// использовать CurrentProfile из снимка мёртвого демона.
		return ResolvedState{Status: StatusStale, State: st, PID: st.PID}
	}

	pid, err := ReadPidForProfile(profile)
	if err != nil || pid <= 0 {
		return ResolvedState{Status: StatusAbsent}
	}
	if !isProcessAlive(pid) || !pidBelongsToDaemon(pid, profile) {
		return ResolvedState{Status: StatusStale, PID: pid}
	}
	return ResolvedState{Status: StatusLegacy, PID: pid}
}

// AcquireKernelLock берёт неблокирующий flock на kernel.lock — единственный
// арбитр для tun/raw: второй kernel-демон (включая autoswitch в kernel-
// режимах) лок не получит. Лок держится fd открытого файла и отпускается
// ядром при завершении процесса (в т.ч. SIGKILL). Release идемпотентен.
func AcquireKernelLock() (release func(), acquired bool, err error) {
	path := filepath.Join(PidFilesDir(), "kernel.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return nil, false, fmt.Errorf("open kernel lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, false, nil
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			f.Close()
		})
	}
	return release, true, nil
}
