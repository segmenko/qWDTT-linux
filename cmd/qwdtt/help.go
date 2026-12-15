package main

import (
	"fmt"
	"sort"
	"strings"
)

type helpFlag struct {
	spec string
	desc string
}

type helpSub struct {
	synopsis string
	summary  string
}

type helpEntry struct {
	synopsis string
	summary  string
	usage    string
	flags    []helpFlag
	subs     []helpSub
	examples []string
}

var commandAliases = map[string]string{
	"rm":     "remove",
	"mv":     "move",
	"ls":     "list",
	"sh":     "show",
	"en":     "enable",
	"dis":    "disable",
	"id":     "device-id",
	"con":    "connect",
	"discon": "disconnect",
	"sw":     "switch",
	"deb":    "debug",
	"lg":     "log",
	"sub":    "subscription",
}

var subcommandAliases = map[string]map[string]string{
	"bl": {
		"ls": "list",
		"rm": "remove",
		"fd": "find",
	},
	"subscription": {
		"sh":  "show",
		"rm":  "remove",
		"mv":  "move",
		"upd": "update",
	},
}

var helpGroups = []struct {
	title    string
	commands []string
}{
	{"Profile Management", []string{"add", "edit", "remove", "move", "list", "show", "share", "enable", "disable", "import"}},
	{"Subscription", []string{"subscription"}},
	{"Connection", []string{"connect", "disconnect", "switch", "log", "debug", "test"}},
	{"Device ID", []string{"device-id", "regenerate-id"}},
	{"Bypass Routes", []string{"bl"}},
	{"General", []string{"version", "help"}},
}

var commandHelp = map[string]helpEntry{
	"add": {
		synopsis: "add <name> <url>",
		summary:  "Add or renew a profile from a wdtt:// or qwdtt://config? link",
		usage:    "qwdtt add <name> <url>",
		examples: []string{
			"qwdtt add myserver wdtt://1.2.3.4:56000:secret",
			"qwdtt add office \"qwdtt://config?name=office&peer=1.2.3.4:56000&pass=secret\"",
			"qwdtt add wdtt://1.2.3.4:56000:secret#myserver",
		},
	},
	"edit": {
		synopsis: "edit <name1> [name2] ...",
		summary:  "Edit existing profiles; flags apply to all listed profiles",
		usage:    "qwdtt edit <name1> [name2] ... [flags]",
		flags: []helpFlag{
			{"-peer ADDR", "Peer address as IP:port"},
			{"-password PASS", "TURN password"},
			{"-hashes H1,H2", "Comma-separated hashes"},
			{"-device-id ID", "Device ID (16 hex characters)"},
			{"-listen ADDR", "Local listen address"},
			{"-priority N", "Profile priority (highest first)"},
			{"-workers N", "Number of workers (multiple of 9)"},
			{"-groups G1,G2", "Profile groups; 'none' clears them"},
			{"-vk-auth MODE", "VK auth mode: anonymous, account, teams"},
			{"-teams-cache PATH", "VK Teams credentials cache file"},
		},
		examples: []string{
			"qwdtt edit myserver -workers 18",
			"qwdtt edit work1 work2 -priority 100",
			"qwdtt edit myserver -groups office,test",
		},
	},
	"remove": {
		synopsis: "remove <name1> [name2] ...",
		summary:  "Remove profiles",
		usage:    "qwdtt remove <name1> [name2] ... [-y]",
		flags: []helpFlag{
			{"-y, --yes", "Skip confirmation prompt"},
		},
		examples: []string{
			"qwdtt remove myserver",
			"qwdtt remove a b c -y",
		},
	},
	"move": {
		synopsis: "move <old> <new>",
		summary:  "Rename a profile",
		usage:    "qwdtt move <old_name> <new_name>",
		examples: []string{
			"qwdtt move old-name new-name",
		},
	},
	"list": {
		synopsis: "list [<group> ...] [flags]",
		summary:  "Show profiles, optionally filtered by group or status",
		usage:    "qwdtt list [<group> ...] [flags]",
		flags: []helpFlag{
			{"-en, -enabled", "Show only enabled profiles"},
			{"-dis, -disabled", "Show only disabled profiles"},
			{"-ro", "Show only read-only profiles"},
			{"-active, -A", "Show only running profiles"},
			{"-sub", "Show only profiles managed by a subscription"},
			{"-no-ip", "Hide the peer IP column"},
		},
		examples: []string{
			"qwdtt list",
			"qwdtt list work",
			"qwdtt list -en",
			"qwdtt list -active",
			"qwdtt list -no-ip",
		},
	},
	"show": {
		synopsis: "show <name1> [name2] ...",
		summary:  "Show profile details",
		usage:    "qwdtt show <name1> [name2] ...",
		examples: []string{
			"qwdtt show myserver",
		},
	},
	"share": {
		synopsis: "share <name> [-qwdtt|-q]",
		summary:  "Show a profile share link",
		usage:    "qwdtt share <name> [-qwdtt|-q]",
		flags: []helpFlag{
			{"-qwdtt, -q", "Use qwdtt://config? format instead of wdtt://"},
		},
		examples: []string{
			"qwdtt share myserver",
			"qwdtt share myserver -q",
		},
	},
	"enable": {
		synopsis: "enable <name1> [name2] ...",
		summary:  "Enable profiles",
		usage:    "qwdtt enable <name1> [name2] ...",
		examples: []string{
			"qwdtt enable myserver",
		},
	},
	"disable": {
		synopsis: "disable <name1> [name2] ...",
		summary:  "Disable profiles",
		usage:    "qwdtt disable <name1> [name2] ...",
		examples: []string{
			"qwdtt disable myserver",
		},
	},
	"import": {
		synopsis: "import <file>",
		summary:  "Import profiles from a JSON file",
		usage:    "qwdtt import <file.json> [-dry-run]",
		flags: []helpFlag{
			{"-dry-run", "Print what would be imported without saving"},
		},
		examples: []string{
			"qwdtt import profiles.json",
			"qwdtt import profiles.json -dry-run",
		},
	},
	"subscription": {
		synopsis: "subscription <add|remove|show|move|update>",
		summary:  "Manage subscriptions",
		usage:    "qwdtt subscription <command> [flags]",
		subs: []helpSub{
			{"add <url>", "Add a subscription (name is taken from the JSON)"},
			{"add <name> <url>", "Add a subscription with an explicit name"},
			{"show [name]", "Show one subscription or list all"},
			{"remove <name>", "Remove a subscription and its profiles"},
			{"move <old> <new>", "Rename a subscription"},
			{"update [name]", "Refresh profiles from subscriptions"},
		},
		flags: []helpFlag{
			{"-y, --yes", "Skip confirmation prompts"},
		},
		examples: []string{
			"qwdtt subscription add https://example.com/sub.json",
			"qwdtt subscription add office https://example.com/sub.json -y",
			"qwdtt subscription show",
			"qwdtt subscription update -y",
		},
	},
	"connect": {
		synopsis: "connect [profile] [flags]",
		summary:  "Connect to VPN",
		usage:    "qwdtt connect [profile] [flags] [domains...]",
		flags: []helpFlag{
			{"-mode tun|raw|socks (aliases: wg, wgtun, rawtun, wgsocks)", "Connection mode (default: tun)"},
			{"-workers N", "Number of workers (default: 9)"},
			{"-mtu N", "Tunnel MTU (default: 1280)"},
			{"-hashes H1,H2", "Override profile hashes"},
			{"-dns RESOLVER", "DNS resolver: yandex, cloudflare, google, doh-*, custom:HOST:PORT, doh:URL (default: yandex)"},
			{"-captcha auto|rjs|wv", "Captcha mode (default: auto)"},
			{"-socks-port PORT", "SOCKS5 port, socks mode (default: 9050)"},
			{"-socks-user USER", "SOCKS5 username, socks mode"},
			{"-socks-password PASS", "SOCKS5 password, socks mode"},
			{"-pub, --public", "Bind SOCKS5 to 0.0.0.0, socks mode"},
			{"-listen ADDR", "Bind SOCKS5 to a specific address, socks mode"},
			{"-raw-port PORT", "Raw mode port"},
			{"-transport udp|tcp", "TURN transport (default: udp)"},
			{"-log", "Stream the daemon log to the terminal"},
			{"-bl DOMAINS, --black-list", "Domains that bypass the tunnel (space-separated)"},
			{"-bl-file PATH, --black-list-file", "Read bypass domains from a JSON file (bypassRoutes)"},
			{"-notls", "Skip DTLS, raw mode only"},
			{"-obfs audio|video|unified", "Obfuscation mode (default: audio)"},
			{"-auto-switch, --auto-switch", "Switch to the next profile on failure"},
			{"-timeout N", "Auto-switch timeout in seconds"},
			{"-toggle, --toggle", "Stop the running connection or start one"},
			{"-go-client-binary PATH", "Use an external go_client binary"},
			{"-vk-auth anonymous|account|teams", "VK auth mode (default: teams)"},
			{"-vk-anon-path vkcalls|legacy", "Anonymous VK TURN path"},
			{"-vk-creds-file PATH", "TURN credentials file from a VK account"},
			{"-teams-cache PATH", "VK Teams credentials cache file"},
		},
		examples: []string{
			"qwdtt connect myserver",
			"qwdtt connect -auto-switch",
			"qwdtt connect myserver -mode socks -socks-port 1080",
			"qwdtt connect myserver -bl vk.com yandex.ru",
			"qwdtt connect -toggle",
		},
	},
	"disconnect": {
		synopsis: "disconnect [profile]",
		summary:  "Disconnect from VPN",
		usage:    "qwdtt disconnect [profile] [-y]",
		flags: []helpFlag{
			{"-y, --yes", "Skip confirmation prompt"},
		},
		examples: []string{
			"qwdtt disconnect",
			"qwdtt disconnect myserver -y",
		},
	},
	"switch": {
		synopsis: "switch",
		summary:  "Switch to the next profile in auto-switch mode",
		usage:    "qwdtt switch",
		examples: []string{
			"qwdtt switch",
		},
	},
	"log": {
		synopsis: "log [profile] [-n N] [-f]",
		summary:  "Show the daemon log",
		usage:    "qwdtt log [profile] [-n N] [-f]",
		flags: []helpFlag{
			{"-n N", "Number of trailing lines (default: 40)"},
			{"-f, -follow", "Follow the log"},
		},
		examples: []string{
			"qwdtt log",
			"qwdtt log myserver -n 100",
			"qwdtt log myserver -f",
		},
	},
	"debug": {
		synopsis: "debug",
		summary:  "Show debug info about the connection state",
		usage:    "qwdtt debug",
		examples: []string{
			"qwdtt debug",
		},
	},
	"test": {
		synopsis: "test [profile...] [flags]",
		summary:  "Test profile connectivity",
		usage:    "qwdtt test [profile|link ...] [flags]",
		flags: []helpFlag{
			{"-timeout N", "Test timeout in seconds (default: 10)"},
			{"-delay N", "Delay after connect in seconds (default: 5)"},
			{"-ro", "Test only read-only profiles"},
			{"-enabled, -en", "Test only enabled profiles"},
			{"-disabled, -dis", "Test only disabled profiles"},
			{"-mode tun|raw|socks (aliases: wg, wgtun, rawtun, wgsocks)", "Connection mode (default: tun)"},
			{"-socks-port PORT", "SOCKS5 port, socks mode (default: 9050)"},
			{"-socks-user USER", "SOCKS5 username, socks mode"},
			{"-socks-password PASS", "SOCKS5 password, socks mode"},
			{"-pub, --public", "Bind SOCKS5 to 0.0.0.0, socks mode"},
			{"-listen ADDR", "Bind SOCKS5 to a specific address, socks mode"},
			{"-transport udp|tcp", "TURN transport (default: udp)"},
			{"-group NAME", "Test all profiles in a group"},
			{"-sub", "Test all profiles managed by subscriptions"},
		},
		examples: []string{
			"qwdtt test",
			"qwdtt test myserver",
			"qwdtt test myserver -mode socks -socks-port 9050",
			"qwdtt test -group work",
		},
	},
	"device-id": {
		synopsis: "device-id [id]",
		summary:  "Show or set the Device ID",
		usage:    "qwdtt device-id [16-hex-id]",
		examples: []string{
			"qwdtt device-id",
			"qwdtt device-id 0123456789abcdef",
		},
	},
	"regenerate-id": {
		synopsis: "regenerate-id",
		summary:  "Generate a new Device ID",
		usage:    "qwdtt regenerate-id",
		examples: []string{
			"qwdtt regenerate-id",
		},
	},
	"bl": {
		synopsis: "bl <add|list|remove|find|init|load|unload>",
		summary:  "Manage the bypass routes file (tun/raw: subdomains of listed domains go direct via DNS interception; DoH bypasses it)",
		usage:    "qwdtt bl <command> [options] [domains...]",
		subs: []helpSub{
			{"add <domain...>", "Add domains to the file"},
			{"list", "List domains from the file"},
			{"remove <domain...>", "Remove domains from the file"},
			{"find <domain...>", "Check whether domains exist in the file"},
			{"init [PATH]", "Create a new bypass routes file"},
			{"load <path>", "Hot-reload an existing file for a running connection"},
			{"unload", "Keep only inline -bl domains, drop the bl-file"},
		},
		flags: []helpFlag{
			{"-f, --file PATH", "Path to the bypass routes JSON file"},
			{"-p, --profile PROFILE", "Target a specific running profile (socks/autoswitch)"},
			{"-y, --yes", "Skip confirmation prompt, remove only"},
			{"-r, --reload", "Hot-reload the file after changes (tun/raw/socks)"},
		},
		examples: []string{
			"qwdtt bl list -f ./bl.json",
			"qwdtt bl add vk.com yandex.ru -f ./bl.json -r",
			"qwdtt bl load -p myserver ./bl.json",
		},
	},
	"version": {
		synopsis: "version",
		summary:  "Show version",
		usage:    "qwdtt version",
		examples: []string{
			"qwdtt version",
		},
	},
	"help": {
		synopsis: "help [command]",
		summary:  "Show general help or help for a command",
		usage:    "qwdtt help [command] [subcommand]",
		examples: []string{
			"qwdtt help",
			"qwdtt help connect",
			"qwdtt bl help add",
		},
	},
}

var subcommandHelp = map[string]map[string]helpEntry{
	"bl": {
		"add": {
			summary: "Add domains to the bypass routes file",
			usage:   "qwdtt bl add <domain1> [domain2...] [-f PATH] [-p PROFILE] [-r]",
			flags: []helpFlag{
				{"-f, --file PATH", "Path to the bypass routes JSON file"},
				{"-p, --profile PROFILE", "Target a specific running profile"},
				{"-r, --reload", "Hot-reload the file after changes"},
			},
			examples: []string{
				"qwdtt bl add vk.com yandex.ru -f ./bl.json",
				"qwdtt bl add vk.com -f ./bl.json -r",
			},
		},
		"list": {
			summary: "List domains from the bypass routes file",
			usage:   "qwdtt bl list [-f PATH] [-p PROFILE]",
			flags: []helpFlag{
				{"-f, --file PATH", "Path to the bypass routes JSON file"},
				{"-p, --profile PROFILE", "Target a specific running profile"},
			},
			examples: []string{
				"qwdtt bl list -f ./bl.json",
				"qwdtt bl list -p myserver",
			},
		},
		"remove": {
			summary: "Remove domains from the bypass routes file",
			usage:   "qwdtt bl remove <domain1> [domain2...] [-f PATH] [-p PROFILE] [-y] [-r]",
			flags: []helpFlag{
				{"-f, --file PATH", "Path to the bypass routes JSON file"},
				{"-p, --profile PROFILE", "Target a specific running profile"},
				{"-y, --yes", "Skip confirmation prompt"},
				{"-r, --reload", "Hot-reload the file after changes"},
			},
			examples: []string{
				"qwdtt bl remove vk.com -f ./bl.json",
				"qwdtt bl remove vk.com -f ./bl.json -y -r",
			},
		},
		"find": {
			summary: "Check whether domains exist in the bypass routes file",
			usage:   "qwdtt bl find <domain1> [domain2...] [-f PATH] [-p PROFILE]",
			flags: []helpFlag{
				{"-f, --file PATH", "Path to the bypass routes JSON file"},
				{"-p, --profile PROFILE", "Target a specific running profile"},
			},
			examples: []string{
				"qwdtt bl find vk.com -f ./bl.json",
			},
		},
		"init": {
			summary: "Create a new bypass routes file",
			usage:   "qwdtt bl init [PATH]",
			flags: []helpFlag{
				{"-f, --file PATH", "Path to the bypass routes JSON file"},
			},
			examples: []string{
				"qwdtt bl init",
				"qwdtt bl init ./bl.json",
			},
		},
		"load": {
			summary: "Hot-reload an existing file for a running connection",
			usage:   "qwdtt bl load [-p PROFILE] <path>",
			flags: []helpFlag{
				{"-p, --profile PROFILE", "Target a specific running profile"},
				{"-f, --file PATH", "Path to the bypass routes JSON file"},
			},
			examples: []string{
				"qwdtt bl load ./bl.json",
				"qwdtt bl load -p myserver ./bl.json",
			},
		},
		"unload": {
			summary: "Keep only inline -bl domains, drop the bl-file",
			usage:   "qwdtt bl unload [-p PROFILE]",
			flags: []helpFlag{
				{"-p, --profile PROFILE", "Target a specific running profile"},
			},
			examples: []string{
				"qwdtt bl unload",
				"qwdtt bl unload -p myserver",
			},
		},
	},
	"subscription": {
		"add": {
			summary: "Add a subscription",
			usage:   "qwdtt subscription add <url> [-y]\n  qwdtt subscription add <name> <url> [-y]",
			flags: []helpFlag{
				{"-y, --yes", "Skip confirmation prompt"},
			},
			examples: []string{
				"qwdtt subscription add https://example.com/sub.json",
				"qwdtt subscription add office https://example.com/sub.json -y",
			},
		},
		"show": {
			summary: "Show one subscription or list all",
			usage:   "qwdtt subscription show [name]",
			examples: []string{
				"qwdtt subscription show",
				"qwdtt subscription show office",
			},
		},
		"remove": {
			summary: "Remove a subscription and its profiles",
			usage:   "qwdtt subscription remove <name> [-y]",
			flags: []helpFlag{
				{"-y, --yes", "Skip confirmation prompt"},
			},
			examples: []string{
				"qwdtt subscription remove office",
				"qwdtt subscription remove office -y",
			},
		},
		"move": {
			summary: "Rename a subscription",
			usage:   "qwdtt subscription move <old> <new>",
			examples: []string{
				"qwdtt subscription move old-name new-name",
			},
		},
		"update": {
			summary: "Refresh profiles from subscriptions",
			usage:   "qwdtt subscription update [name] [-y]",
			flags: []helpFlag{
				{"-y, --yes", "Skip confirmation prompt"},
			},
			examples: []string{
				"qwdtt subscription update",
				"qwdtt subscription update office -y",
			},
		},
	},
}

func generalUsage() string {
	width := 0
	for _, e := range commandHelp {
		if len(e.synopsis) > width {
			width = len(e.synopsis)
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "qWDTT-linux v%s - VPN client via VK TURN servers\n\nUsage:  qwdtt [OPTIONS] COMMAND\n", version)
	for _, g := range helpGroups {
		fmt.Fprintf(&b, "\n%s:\n", g.title)
		for _, name := range g.commands {
			e := commandHelp[name]
			fmt.Fprintf(&b, "  %-*s  %s\n", width, e.synopsis, e.summary)
		}
	}
	b.WriteString("\nRun 'qwdtt help <command>' for usage, flags and examples.\n")
	return b.String()
}

var usage = generalUsage()

func isHelpArg(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "--help"
}

func canonicalCommand(name string) (string, bool) {
	if _, ok := commandHelp[name]; ok {
		return name, true
	}
	if canon, ok := commandAliases[name]; ok {
		return canon, true
	}
	return "", false
}

func resolveSubAlias(cmd, name string) string {
	if name == "" {
		return ""
	}
	subs, ok := subcommandHelp[cmd]
	if !ok {
		return ""
	}
	if _, found := subs[name]; found {
		return name
	}
	if canon, ok := subcommandAliases[cmd][name]; ok {
		return canon
	}
	return ""
}

func lookupHelp(cmdArg string, rest []string) (string, string, bool) {
	canon, ok := canonicalCommand(cmdArg)
	if !ok {
		return "", "", false
	}
	sub := ""
	if len(rest) > 0 {
		sub = resolveSubAlias(canon, rest[0])
	}
	return canon, sub, true
}

func helpTarget(args []string) (string, string, bool) {
	if len(args) < 2 {
		return "", "", false
	}
	if isHelpArg(args[0]) {
		return "", "", false
	}
	for i := 1; i < len(args); i++ {
		if args[i] == "-h" || args[i] == "--help" {
			rest := args[1:i]
			if len(rest) == 0 {
				rest = args[i+1:]
			}
			return lookupHelp(args[0], rest)
		}
	}
	if args[1] != "help" {
		return "", "", false
	}
	return lookupHelp(args[0], args[2:])
}

func commandAliasesFor(cmd string) []string {
	var aliases []string
	for alias, canon := range commandAliases {
		if canon == cmd {
			aliases = append(aliases, alias)
		}
	}
	sort.Strings(aliases)
	return aliases
}

func writeHelpFlags(b *strings.Builder, flags []helpFlag) {
	if len(flags) == 0 {
		return
	}
	width := 0
	for _, f := range flags {
		if len(f.spec) > width {
			width = len(f.spec)
		}
	}
	b.WriteString("\nFlags:\n")
	for _, f := range flags {
		fmt.Fprintf(b, "  %-*s  %s\n", width, f.spec, f.desc)
	}
}

func writeHelpExamples(b *strings.Builder, examples []string) {
	if len(examples) == 0 {
		return
	}
	b.WriteString("\nExamples:\n")
	for _, e := range examples {
		fmt.Fprintf(b, "  %s\n", e)
	}
}

func renderHelp(cmd, sub string) string {
	var b strings.Builder

	if sub != "" {
		if entry, ok := subcommandHelp[cmd][sub]; ok {
			fmt.Fprintf(&b, "qwdtt %s %s - %s\n\nUsage:\n  %s\n", cmd, sub, entry.summary, entry.usage)
			writeHelpFlags(&b, entry.flags)
			writeHelpExamples(&b, entry.examples)
			return b.String()
		}
	}

	entry := commandHelp[cmd]
	fmt.Fprintf(&b, "qwdtt %s - %s\n\nUsage:\n  %s\n", cmd, entry.summary, entry.usage)
	if aliases := commandAliasesFor(cmd); len(aliases) > 0 {
		fmt.Fprintf(&b, "\nAliases: %s\n", strings.Join(aliases, ", "))
	}
	if len(entry.subs) > 0 {
		width := 0
		for _, s := range entry.subs {
			if len(s.synopsis) > width {
				width = len(s.synopsis)
			}
		}
		b.WriteString("\nCommands:\n")
		for _, s := range entry.subs {
			fmt.Fprintf(&b, "  %-*s  %s\n", width, s.synopsis, s.summary)
		}
	}
	writeHelpFlags(&b, entry.flags)
	writeHelpExamples(&b, entry.examples)
	if len(entry.subs) > 0 {
		fmt.Fprintf(&b, "\nRun 'qwdtt %s help <command>' for subcommand details.\n", cmd)
	}

	return b.String()
}
