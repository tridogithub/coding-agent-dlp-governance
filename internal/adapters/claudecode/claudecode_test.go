package claudecode

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tridv/guardctl/internal/engine"
)

type fakeRecorder struct {
	calls []string
}

func (f *fakeRecorder) RecordFinding(tool, hookEvent, toolName string, decision engine.Action, ruleName string, count int, masked string) error {
	f.calls = append(f.calls, hookEvent+":"+string(decision)+":"+ruleName)
	if strings.Contains(masked, "supersecretvalue123456") {
		panic("raw secret leaked into a recorded finding")
	}
	return nil
}

func compiledRules(t *testing.T, raws ...engine.RawRule) []engine.Rule {
	t.Helper()
	rules, err := engine.CompileRules(raws)
	if err != nil {
		t.Fatalf("compiling rules: %v", err)
	}
	return rules
}

func TestHandlePromptSubmit_BlocksAndNeverRewritesPrompt(t *testing.T) {
	rules := compiledRules(t, engine.RawRule{Name: "aws-key", Pattern: `AKIA[0-9A-Z]{16}`, Action: "block"})
	stdin := strings.NewReader(`{"prompt": "here AKIAABCDEFGHIJKLMNOP"}`)
	var stdout, stderr bytes.Buffer
	rec := &fakeRecorder{}

	code := HandlePromptSubmit(stdin, &stdout, &stderr, rules, rec)
	if code != ExitBlock {
		t.Fatalf("expected exit code %d, got %d", ExitBlock, code)
	}
	if !strings.Contains(stderr.String(), "aws-key") {
		t.Errorf("expected stderr to name the blocking rule, got %q", stderr.String())
	}
	if len(rec.calls) != 1 || rec.calls[0] != "prompt-submit:block:aws-key" {
		t.Errorf("unexpected recorder calls: %v", rec.calls)
	}
}

func TestHandlePromptSubmit_WarnAddsContextButAllows(t *testing.T) {
	rules := compiledRules(t, engine.RawRule{Name: "email", Pattern: `[a-z]+@[a-z]+\.com`, Action: "warn"})
	stdin := strings.NewReader(`{"prompt": "reach me at jane@acme.com"}`)
	var stdout, stderr bytes.Buffer
	rec := &fakeRecorder{}

	code := HandlePromptSubmit(stdin, &stdout, &stderr, rules, rec)
	if code != 0 {
		t.Fatalf("expected allow (exit 0), got %d", code)
	}
	var out hookOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("expected valid JSON stdout, got %q: %v", stdout.String(), err)
	}
	if out.HookSpecificOutput == nil || out.HookSpecificOutput.AdditionalContext == "" {
		t.Fatalf("expected additionalContext to be set, got %+v", out.HookSpecificOutput)
	}
}

func TestHandlePreToolUse_RedactRewritesInputViaUpdatedInput(t *testing.T) {
	rules := compiledRules(t, engine.RawRule{
		Name: "secret-assign", Pattern: `(token)\s*=\s*\S+`, Flags: "i",
		Action: "redact", Replacement: "$1=[REDACTED]",
	})
	stdin := strings.NewReader(`{"tool_name": "Bash", "tool_input": {"command": "curl -H token=supersecretvalue123456"}}`)
	var stdout, stderr bytes.Buffer
	rec := &fakeRecorder{}

	code := HandlePreToolUse(stdin, &stdout, &stderr, rules, rec)
	if code != 0 {
		t.Fatalf("redact should allow (exit 0), got %d, stderr=%q", code, stderr.String())
	}
	var out hookOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("expected valid JSON stdout: %v", err)
	}
	if out.HookSpecificOutput == nil || out.HookSpecificOutput.UpdatedInput == nil {
		t.Fatalf("expected updatedInput to be set, got %+v", out.HookSpecificOutput)
	}
	updated, _ := json.Marshal(out.HookSpecificOutput.UpdatedInput)
	if strings.Contains(string(updated), "supersecretvalue123456") {
		t.Errorf("updatedInput still contains the raw secret: %s", updated)
	}
	if !strings.Contains(string(updated), "[REDACTED]") {
		t.Errorf("expected updatedInput to contain the redaction marker, got %s", updated)
	}
}

func TestHandlePreToolUse_BlockDeniesViaPermissionDecision(t *testing.T) {
	rules := compiledRules(t, engine.RawRule{Name: "aws-key", Pattern: `AKIA[0-9A-Z]{16}`, Action: "block"})
	stdin := strings.NewReader(`{"tool_name": "Write", "tool_input": {"content": "AKIAABCDEFGHIJKLMNOP"}}`)
	var stdout, stderr bytes.Buffer
	rec := &fakeRecorder{}

	code := HandlePreToolUse(stdin, &stdout, &stderr, rules, rec)
	if code != 0 {
		t.Fatalf("PreToolUse block communicates via JSON, not exit code; got exit %d", code)
	}
	var out hookOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("expected valid JSON stdout: %v", err)
	}
	if out.HookSpecificOutput == nil || out.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("expected permissionDecision=deny, got %+v", out.HookSpecificOutput)
	}
}

func TestHandlePostToolUse_RedactRewritesViaUpdatedToolOutput(t *testing.T) {
	rules := compiledRules(t, engine.RawRule{
		Name: "secret-assign", Pattern: `(token)\s*=\s*\S+`, Flags: "i",
		Action: "redact", Replacement: "$1=[REDACTED]",
	})
	stdin := strings.NewReader(`{"tool_name": "Read", "tool_response": "config has token=supersecretvalue123456 in it"}`)
	var stdout, stderr bytes.Buffer
	rec := &fakeRecorder{}

	code := HandlePostToolUse(stdin, &stdout, &stderr, rules, rec)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	var out hookOutput
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("expected valid JSON stdout: %v", err)
	}
	if out.HookSpecificOutput == nil || !strings.Contains(out.HookSpecificOutput.UpdatedToolOutput, "[REDACTED]") {
		t.Fatalf("expected updatedToolOutput to contain the redaction, got %+v", out.HookSpecificOutput)
	}
	if strings.Contains(out.HookSpecificOutput.UpdatedToolOutput, "supersecretvalue123456") {
		t.Errorf("updatedToolOutput still leaks the raw secret")
	}
}

func TestHandlers_MalformedInputFailsOpen(t *testing.T) {
	rules := compiledRules(t, engine.RawRule{Name: "aws-key", Pattern: `AKIA[0-9A-Z]{16}`, Action: "block"})
	var stdout, stderr bytes.Buffer
	rec := &fakeRecorder{}
	code := HandlePromptSubmit(strings.NewReader("not json"), &stdout, &stderr, rules, rec)
	if code != 0 {
		t.Fatalf("malformed input should fail open (exit 0), got %d", code)
	}
}
