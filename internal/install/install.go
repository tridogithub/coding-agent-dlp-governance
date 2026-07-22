// Package install writes guardctl's hook entries into a coding agent's own
// config file. For Claude Code that's .claude/settings.json (project scope)
// or ~/.claude/settings.json (user scope) — see
// https://code.claude.com/docs/en/hooks for the schema this merges into.
package install

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const marker = "guardctl hook claude-code"

// ClaudeCodeSettingsPath resolves where the hook config should be written.
func ClaudeCodeSettingsPath(scope string) (string, error) {
	switch scope {
	case "project":
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		return filepath.Join(cwd, ".claude", "settings.json"), nil
	case "user":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".claude", "settings.json"), nil
	default:
		return "", fmt.Errorf("unknown scope %q (expected project|user)", scope)
	}
}

// ClaudeCodeGroups lets each hook event be scoped to a different rule
// group at install time — e.g. a stricter group on PreToolUse than on
// prompt-submit. An empty string for a given event means "no --group flag",
// i.e. that event's hook runs every enabled rule, ungrouped (today's
// default behavior).
type ClaudeCodeGroups struct {
	PromptSubmit string
	PreToolUse   string
	PostToolUse  string
}

// InstallClaudeCode merges guardctl's three hook entries (UserPromptSubmit,
// PreToolUse, PostToolUse) into the target settings.json, preserving
// whatever else is already in that file. Idempotent: re-running with a new
// guardctlPath or a different group selection updates the existing entries
// in place instead of duplicating them.
func InstallClaudeCode(settingsPath, guardctlPath string, groups ClaudeCodeGroups) error {
	settings, err := readJSONObject(settingsPath)
	if err != nil {
		return fmt.Errorf("reading %s: %w", settingsPath, err)
	}

	hooks, _ := settings["hooks"].(map[string]any)
	if hooks == nil {
		hooks = map[string]any{}
	}

	hooks["UserPromptSubmit"] = upsertHookGroup(hooks["UserPromptSubmit"], "", command(guardctlPath, "prompt-submit", groups.PromptSubmit))
	hooks["PreToolUse"] = upsertHookGroup(hooks["PreToolUse"], "", command(guardctlPath, "pre-tool-use", groups.PreToolUse))
	hooks["PostToolUse"] = upsertHookGroup(hooks["PostToolUse"], "", command(guardctlPath, "post-tool-use", groups.PostToolUse))
	settings["hooks"] = hooks

	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o755); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(settingsPath), err)
	}
	data, err := json.MarshalIndent(settings, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath, append(data, '\n'), 0o644)
}

func command(guardctlPath, event, group string) string {
	cmd := fmt.Sprintf("%s hook claude-code %s", guardctlPath, event)
	if group != "" {
		cmd += fmt.Sprintf(" --group=%s", group)
	}
	return cmd
}

func readJSONObject(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("existing file is not valid JSON: %w", err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// upsertHookGroup finds a guardctl-owned entry within an event's hook-group
// list and updates its command in place; if none exists yet, it appends one.
// Any other tool's hook entries in the same list are left untouched.
func upsertHookGroup(existing any, matcher, cmd string) []any {
	groups, _ := existing.([]any)

	for _, g := range groups {
		group, ok := g.(map[string]any)
		if !ok {
			continue
		}
		hookList, ok := group["hooks"].([]any)
		if !ok {
			continue
		}
		for _, h := range hookList {
			entry, ok := h.(map[string]any)
			if !ok {
				continue
			}
			if existingCmd, _ := entry["command"].(string); isGuardctlCommand(existingCmd) {
				entry["command"] = cmd
				return groups
			}
		}
	}

	newGroup := map[string]any{
		"hooks": []any{
			map[string]any{"type": "command", "command": cmd},
		},
	}
	if matcher != "" {
		newGroup["matcher"] = matcher
	}
	return append(groups, newGroup)
}

func isGuardctlCommand(cmd string) bool {
	return strings.Contains(cmd, marker)
}
