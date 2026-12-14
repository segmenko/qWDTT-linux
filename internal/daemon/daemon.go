package daemon

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sevlyar/go-daemon"
)

// PidFilesDir returns the directory for PID/socket/log files.
func PidFilesDir() string {
	base := os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			base = "/tmp"
		} else {
			base = filepath.Join(home, ".local", "run")
		}
	}
	dir := filepath.Join(base, "qwdtt")
	_ = os.MkdirAll(dir, 0o755)
	return dir
}

// PidFilePath returns the path to the PID file for a profile.
func PidFilePath(profile string) string {
	return filepath.Join(PidFilesDir(), "qwdtt-"+profile+".pid")
}

// SocketPath returns the unix socket path for a profile.
func SocketPath(profile string) string {
	return filepath.Join(PidFilesDir(), "qwdtt-"+profile+".sock")
}

// LogFilePath returns the path to the log file for a profile.
func LogFilePath(profile string) string {
	return filepath.Join(PidFilesDir(), "qwdtt-"+profile+".log")
}

func ListLogProfileNames() []string {
	dir := PidFilesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if !strings.HasSuffix(name, ".log") || !strings.HasPrefix(name, "qwdtt-") {
			continue
		}
		profile := strings.TrimSuffix(name, ".log")
		profile = strings.TrimPrefix(profile, "qwdtt-")
		if profile != "" {
			names = append(names, profile)
		}
	}
	return names
}

type DaemonManager struct {
	profile    string
	autoSwitch bool
	daemonCtx  *daemon.Context
}

func NewDaemonManager(profile string, autoSwitch bool) *DaemonManager {
	dm := &DaemonManager{
		profile:    profile,
		autoSwitch: autoSwitch,
	}
	return dm
}

func (dm *DaemonManager) DaemonProfileName() string {
	if dm.autoSwitch {
		return "autoswitch"
	}
	return dm.profile
}

// daemonWorkDir возвращает рабочий каталог демона: cwd запускающего
// процесса. Демон переисполняется из тех же os.Args, поэтому относительные
// пути аргументов connect (-bl-file и т.п.) должны резолвиться так же, как
// в шелле пользователя, а не от "/". Pid/log/socket при этом абсолютны
// (PidFilesDir) и от WorkDir не зависят.
func daemonWorkDir() string {
	wd, err := os.Getwd()
	if err != nil || wd == "" {
		return "/"
	}
	return wd
}

func (dm *DaemonManager) Start() (*os.Process, bool, error) {
	// In the parent process: truncate the log file so each new
	// connection session starts with a clean log (old sessions'
	// entries are discarded).
	if !daemon.WasReborn() {
		_ = os.Truncate(LogFilePath(dm.DaemonProfileName()), 0)
	}

	dm.daemonCtx = &daemon.Context{
		PidFileName: PidFilePath(dm.DaemonProfileName()),
		PidFilePerm: 0o644,
		LogFileName: LogFilePath(dm.DaemonProfileName()),
		LogFilePerm: 0o644,
		WorkDir:     daemonWorkDir(),
		Umask:       022,
		Args:        append([]string{filepath.Base(os.Args[0])}, os.Args[1:]...),
	}

	if daemon.WasReborn() {
		_, err := dm.daemonCtx.Reborn()
		if err != nil {
			return nil, false, fmt.Errorf("daemon child init: %w", err)
		}
		return nil, true, nil
	}

	child, err := dm.daemonCtx.Reborn()
	if err != nil {
		return nil, false, fmt.Errorf("failed to daemonize: %v", err)
	}

	if child != nil {
		return child, false, nil
	}

	return nil, true, nil
}

func (dm *DaemonManager) Release() {
	if dm.daemonCtx != nil {
		_ = dm.daemonCtx.Release()
	}
}

func (dm *DaemonManager) Stop() {
	if dm.daemonCtx != nil {
		proc, err := dm.daemonCtx.Search()
		if err == nil && proc != nil {
			_ = proc.Signal(syscall.SIGTERM)
		}
	}
}

func (dm *DaemonManager) Pid() (int, error) {
	pidStr, err := os.ReadFile(PidFilePath(dm.DaemonProfileName()))
	if err != nil {
		return 0, fmt.Errorf("pid file not found: %w", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidStr)))
	if err != nil {
		return 0, fmt.Errorf("invalid pid: %w", err)
	}
	return pid, nil
}

func isProcessAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func killProcess(pid int, sig syscall.Signal) error {
	return syscall.Kill(pid, sig)
}

func signalProcessGroup(pid int, sig syscall.Signal) error {
	pgid, err := syscall.Getpgid(pid)
	if err != nil {
		return err
	}
	return syscall.Kill(-pgid, sig)
}

func cleanupPidFile(profile string) {
	_ = os.Remove(PidFilePath(profile))
}

// IsAutoSwitchDaemon checks if the current process is an autoswitch daemon.
func IsAutoSwitchDaemon() bool {
	pid, err := os.ReadFile(PidFilePath("autoswitch"))
	return err == nil && strings.TrimSpace(string(pid)) != ""
}

// IsDaemonRunning checks if a daemon process for the given profile is running.
func IsDaemonRunning(profile string) bool {
	pidStr, err := os.ReadFile(PidFilePath(profile))
	if err != nil {
		// Fallback: check via pgrep in case PID file was cleaned up
		return isProcessRunningByName(profile)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidStr)))
	if err != nil {
		return false
	}
	return isProcessAlive(pid)
}

// isProcessRunningByName checks if any qwdtt process contains the profile name in cmdline.
func isProcessRunningByName(profile string) bool {
	cmd := exec.Command("pgrep", "-f", "qwdtt")
	output, err := cmd.Output()
	if err != nil {
		return false
	}
	pids := strings.Split(strings.TrimSpace(string(output)), "\n")
	selfPID := fmt.Sprintf("%d", os.Getpid())
	for _, pid := range pids {
		pid = strings.TrimSpace(pid)
		if pid == "" || pid == selfPID {
			continue
		}
		cmdlinePath := fmt.Sprintf("/proc/%s/cmdline", pid)
		cmdlineData, err := os.ReadFile(cmdlinePath)
		if err != nil {
			continue
		}
		if strings.Contains(string(cmdlineData), profile) {
			return true
		}
	}
	return false
}

func initSignalHandler(done chan struct{}, sigCh chan os.Signal) {
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		for sig := range sigCh {
			fmt.Printf("\n[*] Получен сигнал: %s\n", sig)
			switch sig {
			case syscall.SIGUSR1:
				fmt.Println("[*] Перезагрузка конфигурации...")
			case syscall.SIGUSR2:
				fmt.Println("[*] Переключение уровня логирования...")
			default:
				close(done)
				return
			}
		}
	}()
}

func KillByPidFile(profile string) bool {
	pid, err := ReadPidForProfile(profile)
	if err != nil {
		return false
	}
	if pid == 0 {
		return false
	}
	return killDaemonProcess(pid, profile)
}

// ReadPidForProfile reads PID from pidfile (exported).
func ReadPidForProfile(profile string) (int, error) {
	path := PidFilePath(profile)
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("invalid pid in %s: %w", path, err)
	}
	return pid, nil
}

// pidBelongsToQwdtt проверяет, что PID принадлежит живому процессу qwdtt
// (защита от устаревшего pid-файла с рециклированным PID).
func pidBelongsToQwdtt(pid int) bool {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "qwdtt")
}

// forceKillTree принудительно завершает процесс; если он — лидер группы
// (демон go-daemon делает setsid), убивается вся группа, чтобы заодно
// умерли go_client-подпроцессы. Если лидером группы процесс не является,
// группу не трогаем (иначе можно убить шелл пользователя).
func forceKillTree(pid int) {
	if pgid, err := syscall.Getpgid(pid); err == nil && pgid == pid {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
}

// waitPidExit ждёт, пока процесс завершится, не дольше timeout.
func waitPidExit(pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(200 * time.Millisecond)
		if !isProcessAlive(pid) {
			return true
		}
	}
	return !isProcessAlive(pid)
}

// gracefulStopTimeout — maximum time killDaemonProcess waits for the daemon to
// exit after SIGINT before escalating to SIGKILL.
//
// Breakdown of the worst-case graceful path inside the daemon:
//   - adapter.Stop() sends STOP+SIGINT to go_client and waits up to 3 s for a
//     clean exit, then SIGKILL + 2 s more = 5 s total for go_client to die.
//   - teardownNetwork (WireGuard / raw TUN removal) is fast (< 1 s).
//   - Some slack for OS scheduling and signal delivery.
//
// 8 s comfortably covers this without the previous 12 s wait that matched the
// old 10 s adapter timeout.
const gracefulStopTimeout = 8 * time.Second

func killDaemonProcess(pid int, profile string) bool {
	if pid == os.Getpid() {
		return false
	}
	if !pidBelongsToQwdtt(pid) {
		// Устаревший pid-файл (PID перешёл другому процессу) — только чистим файл.
		CleanupPidFile(profile)
		return false
	}

	fmt.Printf("[*] Завершение процесса qwdtt (PID: %d) для профиля '%s'...\n", pid, profile)
	defer CleanupPidFile(profile)

	_ = syscall.Kill(pid, syscall.SIGINT)
	if waitPidExit(pid, gracefulStopTimeout) {
		return true
	}

	fmt.Printf("[*] Принудительное завершение PID: %d...\n", pid)
	forceKillTree(pid)
	waitPidExit(pid, 2*time.Second)
	return true
}

// qwdttPids возвращает PID всех процессов qwdtt (кроме себя) через pgrep.
func qwdttPids() []int {
	cmd := exec.Command("pgrep", "-f", "qwdtt")
	output, err := cmd.Output()
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		pid, err := strconv.Atoi(line)
		if err != nil || pid == os.Getpid() {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}

func pidCmdlineMatchesProfile(pid int, profile string) bool {
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	return strings.Contains(string(cmdline), profile)
}

func KillByPgrep(targetProfile string) {
	pids := qwdttPids()
	targets := make([]int, 0, len(pids))
	for _, pid := range pids {
		if pidCmdlineMatchesProfile(pid, targetProfile) {
			targets = append(targets, pid)
		}
	}
	if len(targets) == 0 {
		return
	}

	for _, pid := range targets {
		fmt.Printf("[*] Завершение процесса qwdtt (PID: %d) для профиля '%s'...\n", pid, targetProfile)
		_ = syscall.Kill(pid, syscall.SIGINT)
	}

	// Ждём graceful-остановку всех целей, потом эскалируем.
	deadline := time.Now().Add(gracefulStopTimeout)
	for time.Now().Before(deadline) {
		alive := false
		for _, pid := range targets {
			if isProcessAlive(pid) {
				alive = true
				break
			}
		}
		if !alive {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}

	for _, pid := range targets {
		if isProcessAlive(pid) {
			fmt.Printf("[*] Принудительное завершение PID: %d...\n", pid)
			forceKillTree(pid)
		}
	}
}

func CleanupPidFile(profile string) {
	_ = os.Remove(PidFilePath(profile))
}
