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
		WorkDir:     "/",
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

func killDaemonProcess(pid int, profile string) bool {
	if pid == os.Getpid() {
		return false
	}

	fmt.Printf("[*] Завершение процесса qwdtt (PID: %d) для профиля '%s'...\n", pid, profile)
	defer CleanupPidFile(profile)

	_ = syscall.Kill(pid, syscall.SIGINT)
	time.Sleep(2 * time.Second)

	if isProcessAlive(pid) {
		fmt.Printf("[*] Принудительное завершение PID: %d...\n", pid)
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
	return true
}

func KillByPgrep(targetProfile string) {
	cmd := exec.Command("pgrep", "-f", "qwdtt")
	output, err := cmd.Output()
	if err != nil {
		return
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
		if strings.Contains(string(cmdlineData), targetProfile) {
			fmt.Printf("[*] Завершение процесса qwdtt (PID: %s) для профиля '%s'...\n", pid, targetProfile)
			exec.Command("kill", "-INT", pid).Run()
		}
	}

	time.Sleep(2 * time.Second)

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
		if strings.Contains(string(cmdlineData), targetProfile) {
			if exec.Command("kill", "-0", pid).Run() == nil {
				fmt.Printf("[*] Принудительное завершение PID: %s...\n", pid)
				exec.Command("kill", "-9", pid).Run()
			}
		}
	}
}

func CleanupPidFile(profile string) {
	_ = os.Remove(PidFilePath(profile))
}
