package install

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallClaudeCode_CreatesNewFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude", "settings.json")

	if err := InstallClaudeCode(path, "/usr/local/bin/guardctl", ClaudeCodeGroups{}); err != nil {
		t.Fatalf("install failed: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading written file: %v", err)
	}
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("written file is not valid JSON: %v", err)
	}
	hooks := settings["hooks"].(map[string]any)
	for _, event := range []string{"UserPromptSubmit", "PreToolUse", "PostToolUse"} {
		if _, ok := hooks[event]; !ok {
			t.Errorf("expected %s hook entry, got hooks=%+v", event, hooks)
		}
	}
	if !strings.Contains(string(data), "hook claude-code prompt-submit") {
		t.Errorf("expected prompt-submit command in written file:\n%s", data)
	}
}

func TestInstallClaudeCode_PreservesExistingSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	existing := `{
		"model": "claude-sonnet-5",
		"hooks": {
			"PreToolUse": [
				{"matcher": "Bash", "hooks": [{"type": "command", "command": "echo some-other-tool"}]}
			]
		}
	}`
	if err := os.WriteFile(path, []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := InstallClaudeCode(path, "/usr/local/bin/guardctl", ClaudeCodeGroups{}); err != nil {
		t.Fatalf("install failed: %v", err)
	}

	data, _ := os.ReadFile(path)
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatalf("not valid JSON: %v", err)
	}
	if settings["model"] != "claude-sonnet-5" {
		t.Errorf("expected unrelated top-level key to survive, got %+v", settings)
	}
	preToolUse := settings["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(preToolUse) != 2 {
		t.Fatalf("expected the pre-existing Bash hook group to be preserved alongside guardctl's, got %d groups: %+v", len(preToolUse), preToolUse)
	}
}

func TestInstallClaudeCode_IsIdempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude", "settings.json")

	if err := InstallClaudeCode(path, "/usr/local/bin/guardctl", ClaudeCodeGroups{}); err != nil {
		t.Fatal(err)
	}
	if err := InstallClaudeCode(path, "/opt/homebrew/bin/guardctl", ClaudeCodeGroups{}); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(path)
	var settings map[string]any
	json.Unmarshal(data, &settings)
	preToolUse := settings["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(preToolUse) != 1 {
		t.Fatalf("expected re-running install to update in place, not duplicate; got %d groups", len(preToolUse))
	}
	if !strings.Contains(string(data), "/opt/homebrew/bin/guardctl") {
		t.Errorf("expected the updated path to be reflected: %s", data)
	}
	if strings.Contains(string(data), "/usr/local/bin/guardctl") {
		t.Errorf("expected the old path to be replaced, not left alongside the new one: %s", data)
	}
}

func TestInstallClaudeCode_PerEventGroupFlags(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".claude", "settings.json")

	err := InstallClaudeCode(path, "/usr/local/bin/guardctl", ClaudeCodeGroups{
		PreToolUse:  "strict",
		PostToolUse: "strict",
		// PromptSubmit intentionally left empty: should get no --group flag.
	})
	if err != nil {
		t.Fatalf("install failed: %v", err)
	}

	data, _ := os.ReadFile(path)
	content := string(data)
	if !strings.Contains(content, "pre-tool-use --group=strict") {
		t.Errorf("expected PreToolUse command to include --group=strict:\n%s", content)
	}
	if !strings.Contains(content, "post-tool-use --group=strict") {
		t.Errorf("expected PostToolUse command to include --group=strict:\n%s", content)
	}
	if strings.Contains(content, "prompt-submit --group") {
		t.Errorf("expected UserPromptSubmit to have no --group flag when none was requested:\n%s", content)
	}

	// Re-running with a different group must update in place, not duplicate.
	err = InstallClaudeCode(path, "/usr/local/bin/guardctl", ClaudeCodeGroups{PreToolUse: "lenient"})
	if err != nil {
		t.Fatalf("second install failed: %v", err)
	}
	data, _ = os.ReadFile(path)
	var settings map[string]any
	json.Unmarshal(data, &settings)
	preToolUse := settings["hooks"].(map[string]any)["PreToolUse"].([]any)
	if len(preToolUse) != 1 {
		t.Fatalf("expected the group change to update in place, not duplicate; got %d groups", len(preToolUse))
	}
	if !strings.Contains(string(data), "pre-tool-use --group=lenient") {
		t.Errorf("expected the updated group to be reflected:\n%s", data)
	}
}

func TestClaudeCodeSettingsPath_ProjectAndUser(t *testing.T) {
	p, err := ClaudeCodeSettingsPath("project")
	if err != nil || !strings.HasSuffix(p, filepath.Join(".claude", "settings.json")) {
		t.Errorf("unexpected project path: %q err=%v", p, err)
	}
	u, err := ClaudeCodeSettingsPath("user")
	if err != nil || !strings.Contains(u, filepath.Join(".claude", "settings.json")) {
		t.Errorf("unexpected user path: %q err=%v", u, err)
	}
	if _, err := ClaudeCodeSettingsPath("bogus"); err == nil {
		t.Error("expected an error for an unknown scope")
	}
}
