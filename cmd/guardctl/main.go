// guardctl is a local DLP guardrail for coding agents: it hooks into each
// agent's native hook mechanism (starting with Claude Code) to catch
// secrets and PII before they reach the model, or before they leave the
// model in a tool result — see /Users/.../coding-agent-dlp-governance for
// the full design rationale.
package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/tridv/guardctl/internal/adapters/claudecode"
	"github.com/tridv/guardctl/internal/dashboard"
	"github.com/tridv/guardctl/internal/engine"
	"github.com/tridv/guardctl/internal/install"
	"github.com/tridv/guardctl/internal/store"
)

func loadDefaultRules() ([]engine.RawRule, error) {
	return engine.DefaultRules()
}

func serveHTTP(addr string, handler http.Handler) error {
	return http.ListenAndServe(addr, handler)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "hook":
		os.Exit(runHook(os.Args[2:]))
	case "init":
		os.Exit(runInit(os.Args[2:]))
	case "serve":
		os.Exit(runServe(os.Args[2:]))
	case "version":
		fmt.Println("guardctl (dev)")
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "guardctl: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `guardctl — local DLP guardrail for coding agents

Usage:
  guardctl init [--tool claude-code] [--scope project|user]
                [--prompt-group NAME] [--pre-tool-group NAME] [--post-tool-group NAME]
      Install guardctl's hooks into an agent's config. The --*-group flags
      scope a hook event to one rule group (created via the dashboard)
      instead of every enabled rule — e.g. a stricter group on tool calls
      than on prompts. Omit a flag to leave that event ungrouped.

  guardctl hook claude-code <prompt-submit|pre-tool-use|post-tool-use> [--group=name1,name2]
      Invoked BY Claude Code itself per the hook config 'init' writes.
      Reads the hook's JSON payload from stdin. --group restricts this
      invocation to rules in the named group(s) — a strict allowlist, not
      additive with ungrouped rules.

  guardctl serve [--port 4127]
      Start the local findings/rules dashboard. Requires
      GUARDCTL_DASHBOARD_PASSWORD to be set (or --password).

Environment:
  GUARDCTL_DB_PATH               override the sqlite database location
  GUARDCTL_DASHBOARD_PASSWORD    dashboard password (required for 'serve')
`)
}

func defaultDBPath() string {
	if p := os.Getenv("GUARDCTL_DB_PATH"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".guardctl", "data", "guardctl.sqlite")
}

func openStoreSeeded() (*store.Store, error) {
	s, err := store.Open(defaultDBPath())
	if err != nil {
		return nil, err
	}
	defaults, err := loadDefaultRules()
	if err != nil {
		s.Close()
		return nil, err
	}
	if _, err := s.SeedTeamRules(defaults); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func runHook(args []string) int {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "guardctl hook: expected <tool> <event>, e.g. `guardctl hook claude-code pre-tool-use`")
		return 1
	}
	tool, event := args[0], args[1]

	var groups []string
	for _, a := range args[2:] {
		if val, ok := strings.CutPrefix(a, "--group="); ok && val != "" {
			groups = strings.Split(val, ",")
		}
	}

	if tool != "claude-code" {
		fmt.Fprintf(os.Stderr, "guardctl hook: %s is not implemented yet — only claude-code ships in this build\n", tool)
		return 0 // fail open: never break the agent's turn over an unsupported tool
	}

	s, err := openStoreSeeded()
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardctl: %v\n", err)
		return 0 // fail open on our own storage errors, same reasoning as malformed hook input
	}
	defer s.Close()

	rules, err := s.CompiledRulesForGroups(groups)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardctl: %v\n", err)
		return 0
	}

	switch event {
	case "prompt-submit":
		return claudecode.HandlePromptSubmit(os.Stdin, os.Stdout, os.Stderr, rules, s)
	case "pre-tool-use":
		return claudecode.HandlePreToolUse(os.Stdin, os.Stdout, os.Stderr, rules, s)
	case "post-tool-use":
		return claudecode.HandlePostToolUse(os.Stdin, os.Stdout, os.Stderr, rules, s)
	default:
		fmt.Fprintf(os.Stderr, "guardctl hook: unknown claude-code event %q\n", event)
		return 0
	}
}

func runInit(args []string) int {
	tool := "claude-code"
	scope := "project"
	var groups install.ClaudeCodeGroups
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--tool":
			i++
			if i < len(args) {
				tool = args[i]
			}
		case "--scope":
			i++
			if i < len(args) {
				scope = args[i]
			}
		case "--prompt-group":
			i++
			if i < len(args) {
				groups.PromptSubmit = args[i]
			}
		case "--pre-tool-group":
			i++
			if i < len(args) {
				groups.PreToolUse = args[i]
			}
		case "--post-tool-group":
			i++
			if i < len(args) {
				groups.PostToolUse = args[i]
			}
		}
	}

	if tool != "claude-code" {
		fmt.Fprintf(os.Stderr, "guardctl init: %s is not implemented yet — only claude-code ships in this build\n", tool)
		return 1
	}

	settingsPath, err := install.ClaudeCodeSettingsPath(scope)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardctl init: %v\n", err)
		return 1
	}

	guardctlPath, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardctl init: could not resolve this binary's own path: %v\n", err)
		return 1
	}

	if err := install.InstallClaudeCode(settingsPath, guardctlPath, groups); err != nil {
		fmt.Fprintf(os.Stderr, "guardctl init: %v\n", err)
		return 1
	}

	// Seed the DB (and its rules) now, rather than waiting for the first
	// hook invocation, so `guardctl serve` immediately has something to show.
	if s, err := openStoreSeeded(); err == nil {
		s.Close()
	}

	fmt.Printf("guardctl: installed Claude Code hooks into %s\n", settingsPath)
	return 0
}

func runServe(args []string) int {
	port := "4127"
	password := os.Getenv("GUARDCTL_DASHBOARD_PASSWORD")
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--port":
			i++
			if i < len(args) {
				port = args[i]
			}
		case "--password":
			i++
			if i < len(args) {
				password = args[i]
			}
		}
	}

	s, err := openStoreSeeded()
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardctl serve: %v\n", err)
		return 1
	}
	defer s.Close()

	handler, err := dashboard.NewServer(s, password)
	if err != nil {
		fmt.Fprintf(os.Stderr, "guardctl serve: %v\n", err)
		return 1
	}

	addr := "127.0.0.1:" + port
	fmt.Printf("guardctl: dashboard at http://%s\n", addr)
	if err := serveHTTP(addr, handler); err != nil {
		fmt.Fprintf(os.Stderr, "guardctl serve: %v\n", err)
		return 1
	}
	return 0
}
