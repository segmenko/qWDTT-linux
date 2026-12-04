package main

import (
	"fmt"
	"io"
	"os"

	"github.com/qwdtt/qwdtt/registry"
)

const version = "1.1.9"

var usage = `qWDTT-linux v%s - VPN client via VK TURN servers

Usage:  qwdtt [OPTIONS] COMMAND
` + usageTail

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, &registry.Default); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer, modules *registry.Modules) error {
	if len(args) == 0 {
		_, err := fmt.Fprintf(stderr, usage, version)
		return err
	}

	switch args[0] {
	case "help", "-h", "--help":
		_, err := fmt.Fprintf(stdout, usage, version)
		return err
	case "version", "--version":
		_, err := fmt.Fprintf(stdout, "qWDTT-linux v%s\n", version)
		return err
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
	default:
		return fmt.Errorf("Unknown command: %s\n%s", args[0], usage)
	}
}
