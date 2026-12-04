package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/qwdtt/qwdtt/config"
	"github.com/qwdtt/qwdtt/registry"
)

const version = "1.1.9"

var usage = `qWDTT-linux v%s - VPN client via VK TURN servers

Usage:  qwdtt [OPTIONS] COMMAND

Config commands:
  check <file>        Validate a YAML configuration file
  schema              Print the JSON Schema for configuration
  schema <kind> <type> Print the JSON Schema for a module (transport|inbound <type>)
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
	case "check":
		if len(args) < 2 {
			return errors.New("usage: qwdtt check <file>")
		}
		file, err := os.Open(args[1])
		if err != nil {
			return err
		}
		defer file.Close()
		if err := config.Check(file, modules); err != nil {
			return fmt.Errorf("%s: %w", args[1], err)
		}
		return nil
	case "schema":
		if len(args) == 1 {
			_, err := stdout.Write(config.Schema())
			return err
		}
		if len(args) == 3 {
			schema, err := config.ModuleSchema(modules, args[1], args[2])
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(stdout, string(schema))
			return err
		}
		return errors.New("usage: qwdtt schema [<transport|inbound> <type>]")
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
