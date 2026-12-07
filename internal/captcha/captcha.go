package captcha

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	corenet "github.com/qwdtt/qwdtt/internal/core/net"
	"github.com/qwdtt/qwdtt/internal/daemon"
)

type CaptchaSocket struct {
	path     string
	listener net.Listener
	solveCh  chan string
	closed   bool
	router   atomic.Pointer[corenet.Router]
	mode     atomic.Value // string: "tun" / "socks" / "raw"
	socksPort atomic.Int64
}

func NewCaptchaSocket(profile string) *CaptchaSocket {
	return &CaptchaSocket{
		path:    daemon.SocketPath(profile),
		solveCh: make(chan string, 1),
	}
}

// SetStatus records the connection mode and SOCKS5 port served over STATUS.
func (cs *CaptchaSocket) SetStatus(mode string, socksPort int) {
	cs.mode.Store(mode)
	if socksPort > 0 {
		cs.socksPort.Store(int64(socksPort))
	}
}

func (cs *CaptchaSocket) SetRouter(r *corenet.Router) {
	cs.router.Store(r)
}

func (cs *CaptchaSocket) Start() error {
	_ = os.Remove(cs.path)

	ln, err := net.Listen("unix", cs.path)
	if err != nil {
		return fmt.Errorf("failed to listen on socket %s: %w", cs.path, err)
	}
	cs.listener = ln

	_ = os.Chmod(cs.path, 0o666)

	go cs.acceptLoop()
	return nil
}

func (cs *CaptchaSocket) acceptLoop() {
	for {
		conn, err := cs.listener.Accept()
		if err != nil {
			return
		}
		go cs.handleConn(conn)
	}
}

func (cs *CaptchaSocket) handleConn(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "CAPTCHA_RESULT|") {
			result := strings.TrimPrefix(line, "CAPTCHA_RESULT|")
			select {
			case cs.solveCh <- result:
			default:
			}
			break
		}
		if strings.HasPrefix(line, "BL_RELOAD|") {
			newFile := strings.TrimPrefix(line, "BL_RELOAD|")
			fmt.Fprintf(conn, "%s\n", handleBlReload(newFile))
			break
		}
		if line == "GET_BL" {
			r := cs.router.Load()
			if r == nil {
				fmt.Fprintf(conn, "NOT_READY\n")
				break
			}
			for _, d := range r.SnapshotDomains() {
				fmt.Fprintf(conn, "%s\n", d)
			}
			fmt.Fprintf(conn, "END_BL\n")
			break
		}
		if line == "STATUS" {
			mode, _ := cs.mode.Load().(string)
			if mode == "" {
				mode = "tun"
			}
			fmt.Fprintf(conn, "MODE %s\n", mode)
			fmt.Fprintf(conn, "SOCKS_PORT %d\n", cs.socksPort.Load())
			fmt.Fprintf(conn, "END_STATUS\n")
			break
		}
	}
}

func (cs *CaptchaSocket) SolveChan() <-chan string {
	return cs.solveCh
}

func (cs *CaptchaSocket) Stop() {
	cs.closed = true
	if cs.listener != nil {
		_ = cs.listener.Close()
	}
	_ = os.Remove(cs.path)
}

func SendCaptchaResult(socketPath, result string) error {
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		return fmt.Errorf("failed to connect to socket %s: %w", socketPath, err)
	}
	defer conn.Close()

	_, err = fmt.Fprintf(conn, "CAPTCHA_RESULT|%s\n", result)
	if err != nil {
		return fmt.Errorf("failed to send result: %w", err)
	}
	return nil
}

func SendBlReload(sockPath, abspath string) (string, error) {
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return "", fmt.Errorf("не удалось подключиться к сокету демона %q: %w", sockPath, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(conn, "BL_RELOAD|%s\n", abspath); err != nil {
		return "", fmt.Errorf("не удалось отправить команду демону: %w", err)
	}

	scanner := bufio.NewScanner(conn)
	if scanner.Scan() {
		return scanner.Text(), nil
	}
	if err := scanner.Err(); err != nil {
		return "", fmt.Errorf("ошибка чтения ответа от демона: %w", err)
	}
	return "", fmt.Errorf("демон не ответил (соединение закрыто)")
}

func ForwardStdinToSocket(socketPath string, stopCh <-chan struct{}) {
	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		select {
		case <-stopCh:
			return
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "CAPTCHA_RESULT|") {
			if err := SendCaptchaResult(socketPath, strings.TrimPrefix(line, "CAPTCHA_RESULT|")); err != nil {
				fmt.Fprintf(os.Stderr, "[WARNING] Не удалось отправить результат капчи: %v\n", err)
			}
		}
	}
}

func WaitForSocket(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("socket %s not created within %s", path, timeout)
}

func SocketDir() string {
	return filepath.Dir(daemon.SocketPath(""))
}

// handleBlReload reloads bypass domains from a BL file and returns a status string.
func handleBlReload(newFile string) string {
	if newFile == "" {
		return "RELOAD_OK|bl-reload: empty file path"
	}
	data, err := os.ReadFile(newFile)
	if err != nil {
		return fmt.Sprintf("RELOAD_ERROR|failed to read bl file: %v", err)
	}
	domains := make([]string, 0)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		domains = append(domains, line)
	}
	log.Printf("[КАПЧА] BL_RELOAD: loaded %d domains from %s", len(domains), newFile)
	return fmt.Sprintf("RELOAD_OK|%d domains loaded from %s", len(domains), newFile)
}
