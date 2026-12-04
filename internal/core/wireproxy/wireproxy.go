package wireproxy

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/things-go/go-socks5"
	"github.com/things-go/go-socks5/bufferpool"
	"github.com/windtf/wireproxy"
	"golang.zx2c4.com/wireguard/device"

	cornet "github.com/qwdtt/qwdtt/internal/core/net"
)

// WireproxyRunner manages a wireproxy-based WireGuard + SOCKS5 instance.
type WireproxyRunner struct {
	tun           *wireproxy.VirtualTun
	cancel        context.CancelFunc
	socksPort     int
	socksUser     string
	socksPass     string
	socksBindAddr string
	config        *wireproxy.Configuration
	socksListener net.Listener
	router        *cornet.Router
}

// SetBypass updates bypass lists at runtime.
func (w *WireproxyRunner) SetBypass(domains, ips []string) {
	w.router.Update(domains, ips)
}

// Router returns the bypass router.
func (w *WireproxyRunner) Router() *cornet.Router {
	return w.router
}

// NewWireproxyRunner creates a new WireproxyRunner.
func NewWireproxyRunner(socksPort int, socksUser, socksPass, socksBindAddr string, bypassDomains, bypassIPs []string) *WireproxyRunner {
	if socksBindAddr == "" {
		socksBindAddr = "127.0.0.1"
	}
	return &WireproxyRunner{
		socksPort:     socksPort,
		socksUser:     socksUser,
		socksPass:     socksPass,
		socksBindAddr: socksBindAddr,
		router:        cornet.NewRouter(bypassDomains, bypassIPs),
	}
}

func (w *WireproxyRunner) Start(ctx context.Context, wgConfig string) error {
	tmpFile, err := os.CreateTemp("", "qwdtt-wg-*.conf")
	if err != nil {
		return fmt.Errorf("failed to create temp config: %w", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.WriteString(wgConfig); err != nil {
		tmpFile.Close()
		return fmt.Errorf("failed to write config: %w", err)
	}
	tmpFile.Close()

	configDir := filepath.Dir(tmpFile.Name())
	wireproxyConfigPath := filepath.Join(configDir, "wireproxy.conf")

	var confBuilder strings.Builder
	confBuilder.WriteString(fmt.Sprintf("WGConfig = %s\n", tmpFile.Name()))
	confBuilder.WriteString(fmt.Sprintf("[Socks5]\nBindAddress = %s:%d\n", w.socksBindAddr, w.socksPort))
	if w.socksUser != "" {
		confBuilder.WriteString(fmt.Sprintf("Username = %s\n", w.socksUser))
		confBuilder.WriteString(fmt.Sprintf("Password = %s\n", w.socksPass))
	}

	if err := os.WriteFile(wireproxyConfigPath, []byte(confBuilder.String()), 0o644); err != nil {
		return fmt.Errorf("failed to write wireproxy config: %w", err)
	}
	defer os.Remove(wireproxyConfigPath)

	conf, err := wireproxy.ParseConfig(wireproxyConfigPath)
	if err != nil {
		return fmt.Errorf("failed to parse wireproxy config: %w", err)
	}

	w.config = conf

	ctx, cancel := context.WithCancel(ctx)
	w.cancel = cancel

	tun, err := wireproxy.StartWireguard(conf, device.LogLevelSilent)
	if err != nil {
		cancel()
		return fmt.Errorf("failed to start wireguard: %w", err)
	}

	w.tun = tun

	for _, spawner := range conf.Routines {
		if socksCfg, ok := spawner.(*wireproxy.Socks5Config); ok {
			var authMethods []socks5.Authenticator
			if username := socksCfg.Username; username != "" {
				authMethods = []socks5.Authenticator{
					socks5.UserPassAuthenticator{
						Credentials: socks5.StaticCredentials{socksCfg.Username: socksCfg.Password},
					},
				}
			} else {
				authMethods = []socks5.Authenticator{socks5.NoAuthAuthenticator{}}
			}

			directDialer := &net.Dialer{Timeout: 30 * time.Second, Control: nil}
			options := []socks5.Option{
				socks5.WithDialAndRequest(func(ctx context.Context, network, addr string, req *socks5.Request) (net.Conn, error) {
					if up, _ := w.router.Resolve(dialHost(req)); up == "direct" {
						return directDialer.DialContext(ctx, network, addr)
					}
					return tun.Tnet.DialContext(ctx, network, addr)
				}),
				socks5.WithResolver(tun),
				socks5.WithAuthMethods(authMethods),
				socks5.WithBufferPool(bufferpool.NewPool(256 * 1024)),
			}

			server := socks5.NewServer(options...)

			ln, err := net.Listen("tcp", socksCfg.BindAddress)
			if err != nil {
				return fmt.Errorf("failed to listen on %s: %w", socksCfg.BindAddress, err)
			}
			w.socksListener = ln

			go func() {
				server.Serve(ln)
			}()
		} else {
			go spawner.SpawnRoutine(tun)
		}
	}

	return nil
}

func (w *WireproxyRunner) Stop() error {
	if w.cancel != nil {
		w.cancel()
	}
	if w.socksListener != nil {
		w.socksListener.Close()
	}
	if w.tun != nil && w.tun.Dev != nil {
		w.tun.Dev.Close()
	}
	return nil
}

func dialHost(req *socks5.Request) string {
	if req == nil {
		return ""
	}
	if req.RawDestAddr != nil && req.RawDestAddr.FQDN != "" {
		return req.RawDestAddr.FQDN
	}
	if req.DestAddr != nil && len(req.DestAddr.IP) > 0 {
		return req.DestAddr.IP.String()
	}
	return ""
}
