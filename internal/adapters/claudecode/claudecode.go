// Package claudecode translates Claude Code's hook JSON contract into calls
// against the shared engine, and translates the result back into whatever
// that specific hook event supports doing about it.
//
// Capabilities differ per event (confirmed against code.claude.com/docs/en/hooks):
//   - UserPromptSubmit: cannot modify the prompt text at all — only add
//     additionalContext. A "redact" rule match here can only be logged as a
//     warning; the original prompt still reaches the model unchanged.
//   - PreToolUse: can rewrite tool_input via hookSpecificOutput.updatedInput
//     before the tool executes — this is where a "redact" rule actually
//     rewrites content, e.g. a Bash command embedding a secret.
//   - PostToolUse: can rewrite the tool's result via
//     hookSpecificOutput.updatedToolOutput — e.g. stripping a secret out of
//     a file Claude just read, before it enters the model's context. This
//     is the event notes.txt originally sketched this tool around.
//
// All three block the same way: exit code 2, with the reason on stderr.
package claudecode

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/tridv/guardctl/internal/engine"
)

const ExitBlock = 2

// Recorder is satisfied by *store.Store; kept as an interface here so the
// adapter has no import-time dependency on the store package's concrete type.
type Recorder interface {
	RecordFinding(tool, hookEvent, toolName string, decision engine.Action, ruleName string, count int, masked string) error
}

// recordAll logs failures to stderr rather than discarding them — a
// storage error here must never fail the hook (the agent's turn always
// proceeds), but it also must never fail silently, or a bug like a schema
// constraint mismatch can go unnoticed indefinitely.
func recordAll(stderr io.Writer, rec Recorder, hookEvent, toolName string, decision engine.Action, findings []engine.Finding) {
	for _, f := range findings {
		if err := rec.RecordFinding("claude-code", hookEvent, toolName, decision, f.RuleName, f.Count, f.Masked); err != nil {
			fmt.Fprintf(stderr, "guardctl: failed to record finding for rule %q: %v\n", f.RuleName, err)
		}
	}
}

type hookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
	UpdatedInput             any    `json:"updatedInput,omitempty"`
	UpdatedToolOutput        string `json:"updatedToolOutput,omitempty"`
	AdditionalContext        string `json:"additionalContext,omitempty"`
}

type hookOutput struct {
	HookSpecificOutput *hookSpecificOutput `json:"hookSpecificOutput,omitempty"`
}

// --- UserPromptSubmit ---

type promptSubmitInput struct {
	Prompt string `json:"prompt"`
}

func HandlePromptSubmit(stdin io.Reader, stdout, stderr io.Writer, rules []engine.Rule, rec Recorder) int {
	var in promptSubmitInput
	if err := json.NewDecoder(stdin).Decode(&in); err != nil {
		fmt.Fprintf(stderr, "guardctl: could not parse hook input: %v\n", err)
		return 0 // fail open on a malformed payload — never break the agent over our own bug
	}

	_, findings, blockErr := engine.ScanString(in.Prompt, rules)
	if blockErr != nil {
		recordAll(stderr, rec, "prompt-submit", "", engine.ActionBlock, findings)
		fmt.Fprintf(stderr, "Blocked by guardctl rule %q — this looks like a secret. Remove it and try again.\n", blockErr.RuleName)
		return ExitBlock
	}

	if len(findings) == 0 {
		return 0
	}
	recordAll(stderr, rec, "prompt-submit", "", engine.ActionWarn, findings)
	out := hookOutput{HookSpecificOutput: &hookSpecificOutput{
		HookEventName:     "UserPromptSubmit",
		AdditionalContext: fmt.Sprintf("[guardctl] Heads up: this prompt matched rule(s): %s. It was allowed through, but flagged in the local guardctl dashboard.", engine.JoinRuleNames(findings)),
	}}
	json.NewEncoder(stdout).Encode(out)
	return 0
}

// --- PreToolUse ---

type preToolUseInput struct {
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
}

func HandlePreToolUse(stdin io.Reader, stdout, stderr io.Writer, rules []engine.Rule, rec Recorder) int {
	var in preToolUseInput
	if err := json.NewDecoder(stdin).Decode(&in); err != nil {
		fmt.Fprintf(stderr, "guardctl: could not parse hook input: %v\n", err)
		return 0
	}

	var payload any
	if len(in.ToolInput) > 0 {
		if err := json.Unmarshal(in.ToolInput, &payload); err != nil {
			// Not JSON (or empty) — scan it as a raw string instead.
			payload = string(in.ToolInput)
		}
	}

	result, findings, blockErr := engine.ScanValue(payload, rules)
	if blockErr != nil {
		recordAll(stderr, rec, "pre-tool-use", in.ToolName, engine.ActionBlock, findings)
		out := hookOutput{HookSpecificOutput: &hookSpecificOutput{
			HookEventName:            "PreToolUse",
			PermissionDecision:       "deny",
			PermissionDecisionReason: fmt.Sprintf("Blocked by guardctl rule %q", blockErr.RuleName),
		}}
		json.NewEncoder(stdout).Encode(out)
		return 0
	}

	if len(findings) == 0 {
		return 0
	}

	decision := engine.ActionWarn
	rewritten := false
	for _, f := range findings {
		if f.Action == engine.ActionRedact {
			decision = engine.ActionRedact
			rewritten = true
		}
	}
	recordAll(stderr, rec, "pre-tool-use", in.ToolName, decision, findings)

	out := hookOutput{HookSpecificOutput: &hookSpecificOutput{
		HookEventName: "PreToolUse",
	}}
	if rewritten {
		out.HookSpecificOutput.UpdatedInput = result
	} else {
		out.HookSpecificOutput.AdditionalContext = fmt.Sprintf("[guardctl] This tool call matched rule(s): %s.", engine.JoinRuleNames(findings))
	}
	json.NewEncoder(stdout).Encode(out)
	return 0
}

// --- PostToolUse ---

type postToolUseInput struct {
	ToolName     string `json:"tool_name"`
	ToolResponse string `json:"tool_response"`
}

func HandlePostToolUse(stdin io.Reader, stdout, stderr io.Writer, rules []engine.Rule, rec Recorder) int {
	var in postToolUseInput
	if err := json.NewDecoder(stdin).Decode(&in); err != nil {
		fmt.Fprintf(stderr, "guardctl: could not parse hook input: %v\n", err)
		return 0
	}

	result, findings, blockErr := engine.ScanString(in.ToolResponse, rules)
	if blockErr != nil {
		recordAll(stderr, rec, "post-tool-use", in.ToolName, engine.ActionBlock, findings)
		fmt.Fprintf(stderr, "guardctl: tool output matched blocking rule %q; flagging but the tool already ran.\n", blockErr.RuleName)
		return 0
	}

	if len(findings) == 0 {
		return 0
	}

	decision := engine.ActionWarn
	rewritten := false
	for _, f := range findings {
		if f.Action == engine.ActionRedact {
			decision = engine.ActionRedact
			rewritten = true
		}
	}
	recordAll(stderr, rec, "post-tool-use", in.ToolName, decision, findings)

	out := hookOutput{HookSpecificOutput: &hookSpecificOutput{HookEventName: "PostToolUse"}}
	if rewritten {
		out.HookSpecificOutput.UpdatedToolOutput = result
	} else {
		out.HookSpecificOutput.AdditionalContext = fmt.Sprintf("[guardctl] This tool result matched rule(s): %s.", engine.JoinRuleNames(findings))
	}
	json.NewEncoder(stdout).Encode(out)
	return 0
}
