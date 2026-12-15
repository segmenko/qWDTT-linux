package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/qwdtt/qwdtt/internal/daemon"
	"github.com/qwdtt/qwdtt/internal/goclient"
	"github.com/qwdtt/qwdtt/internal/profile"
	"github.com/qwdtt/qwdtt/internal/subscription"
)

const version = "1.5.1"

func main() {
	// Self-reexec: act as the embedded go_client child process.
	if len(os.Args) > 1 && os.Args[1] == goclient.ChildArg {
		os.Args = append([]string{"qwdtt-go-client"}, os.Args[2:]...)
		goclient.Main()
		os.Exit(0)
	}

	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		_, err := fmt.Fprint(stderr, usage)
		return err
	}

	switch args[0] {
	case "help", "-h", "--help":
		if len(args) == 1 || isHelpArg(args[1]) {
			_, err := fmt.Fprint(stdout, usage)
			return err
		}
		cmd, sub, ok := lookupHelp(args[1], args[2:])
		if !ok {
			return fmt.Errorf("Unknown command: %s\n%s", args[1], strings.TrimRight(usage, "\n"))
		}
		_, err := fmt.Fprint(stdout, renderHelp(cmd, sub))
		return err
	case "version", "--version":
		_, err := fmt.Fprintf(stdout, "qWDTT-linux v%s\n", version)
		return err
	}

	if cmd, sub, ok := helpTarget(args); ok {
		_, err := fmt.Fprint(stdout, renderHelp(cmd, sub))
		return err
	}

	switch args[0] {
	case "add":
		return cmdAdd(args[1:], stdout)
	case "edit":
		return cmdEdit(args[1:], stdout)
	case "remove", "rm":
		return cmdRemove(args[1:], stdout)
	case "move", "mv":
		return cmdMove(args[1:], stdout)
	case "list", "ls":
		return cmdList(args[1:], stdout)
	case "show", "sh":
		return cmdShow(args[1:], stdout)
	case "enable", "en":
		return cmdEnable(args[1:], stdout)
	case "disable", "dis":
		return cmdDisable(args[1:], stdout)
	case "device-id", "id":
		return cmdDeviceID(args[1:], stdout)
	case "regenerate-id":
		return cmdRegenerateID(stdout)
	case "connect", "con":
		return cmdConnect(args[1:], stdout, stderr)
	case "disconnect", "discon":
		return cmdDisconnect(args[1:], stdout, stderr)
	case "switch", "sw":
		return cmdSwitch(stdout, stderr)
	case "debug", "deb":
		return cmdDebug(args[1:], stdout, stderr)
	case "log", "lg":
		return cmdLog(args[1:], stdout, stderr)
	case "test":
		return cmdTest(args[1:], stdout, stderr)
	case "share":
		return cmdShare(args[1:], stdout)
	case "import":
		return cmdImport(args[1:], stdout, stderr)
	case "bl":
		return cmdBl(args[1:], stdout, stderr)
	case "subscription", "sub":
		return cmdSubscription(args[1:], stdout, stderr)
	case "__complete_subscriptions":
		for _, name := range subscription.ListSubscriptions() {
			fmt.Println(name)
		}
		return nil
	case "__complete_enabled":
		for _, name := range profile.ListProfileNames() {
			fmt.Println(name)
		}
		return nil
	case "__complete_disabled":
		for _, name := range profile.ListDisabledProfileNames() {
			fmt.Println(name)
		}
		return nil
	case "__complete_all":
		for _, name := range profile.ListAllProfileNames() {
			fmt.Println(name)
		}
		return nil
	case "__complete_user":
		for _, name := range profile.ListNonReadOnlyProfileNames() {
			fmt.Println(name)
		}
		return nil
	case "__complete_logs":
		for _, name := range daemon.ListLogProfileNames() {
			fmt.Println(name)
		}
		return nil
	case "__complete_groups":
		seen := make(map[string]bool)
		for _, name := range profile.ListAllProfileNames() {
			prof, err := profile.LoadProfile(name)
			if err != nil {
				continue
			}
			for _, g := range prof.Groups {
				if !seen[g] {
					seen[g] = true
					fmt.Println(g)
				}
			}
		}
		return nil
	case "__complete_running":
		running := make(map[string]bool)
		for _, name := range profile.ListAllProfileNames() {
			if daemon.IsDaemonRunning(name) {
				running[name] = true
			}
		}
		if res := daemon.ResolveState("autoswitch"); res.Status == daemon.StatusLive && res.State != nil && res.State.CurrentProfile != "" {
			running[res.State.CurrentProfile] = true
		}
		names := make([]string, 0, len(running))
		for name := range running {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			fmt.Println(name)
		}
		return nil
	default:
		return fmt.Errorf("Unknown command: %s\n%s", args[0], strings.TrimRight(usage, "\n"))
	}
}
