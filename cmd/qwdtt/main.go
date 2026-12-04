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

const usage = `qWDTT-linux v%s - VPN client via VK TURN servers

Usage:  qwdtt [OPTIONS] COMMAND

Config commands:
  check <file>        Validate a YAML configuration file
  schema              Print the JSON Schema for configuration
  schema <kind> <type> Print the JSON Schema for a module (transport|inbound <type>)

Profile Management:
  add <name> <wdtt://... or "qwdtt://config?name=...">  Add or renew a profile
  edit <name1> [name2] ...    Edit existing profiles (alias: none)
  remove <name1> [name2] ...  Remove profiles (alias: rm)
  move <old_name> <new_name>  Rename a profile (alias: mv)
  list [<group1> ...] [flags] Show profiles (alias: ls)
  show <name1> [name2] ...    Show profile details (alias: sh)
  share <name> [-qwdtt|-q]    Show profile share link and QR code
  enable <name1> [name2] ...  Enable profiles (alias: en)
  disable <name1> [name2] ... Disable profiles (alias: dis)
  import <file>               Import profiles from JSON or ZIP file

Subscription:
  subscription <add|remove|show|move|update>  Manage subscriptions (alias: sub)

Connection:
  connect [profile] [flags]   Connect to VPN (alias: con)
  disconnect [profile] [--all]  Disconnect from VPN (alias: discon)
  switch                      Switch to next profile (alias: sw)
  log [profile] [-n N] [-f]   Show daemon log (alias: lg)
  debug                       Show debug information (alias: deb)
  test [profile...] [flags]   Test profile connectivity

Device ID:
  device-id [id]              Show or set Device ID (alias: id)
  regenerate-id               Generate a new Device ID

General:
  version                     Show version
  help                        Show this message
`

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
	default:
		return fmt.Errorf("Unknown command: %s\n%s", args[0], usage)
	}
}
