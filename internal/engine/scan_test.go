package engine

import (
	"strings"
	"testing"
)

func mustRule(t *testing.T, raw RawRule) Rule {
	t.Helper()
	r, err := CompileRule(raw)
	if err != nil {
		t.Fatalf("compiling rule %q: %v", raw.Name, err)
	}
	return r
}

func TestScanString_BlockShortCircuits(t *testing.T) {
	rules := []Rule{
		mustRule(t, RawRule{Name: "aws-key", Pattern: `AKIA[0-9A-Z]{16}`, Action: "block"}),
	}
	result, findings, blockErr := ScanString("here is a key AKIAABCDEFGHIJKLMNOP end", rules)
	if blockErr == nil {
		t.Fatalf("expected a block error")
	}
	if blockErr.RuleName != "aws-key" {
		t.Errorf("blocked by wrong rule: %q", blockErr.RuleName)
	}
	if result != "" {
		t.Errorf("expected empty result on block, got %q", result)
	}
	if len(findings) != 1 || findings[0].RuleName != "aws-key" {
		t.Errorf("expected one finding for the blocking rule, got %+v", findings)
	}
	if strings.Contains(findings[0].Masked, "ABCDEFGHIJKLMNOP") {
		t.Errorf("masked preview leaked the raw secret: %q", findings[0].Masked)
	}
}

func TestScanString_RedactRewritesText(t *testing.T) {
	rules := []Rule{
		mustRule(t, RawRule{Name: "secret-assign", Pattern: `(token)\s*=\s*\S+`, Flags: "i", Action: "redact", Replacement: "$1=[REDACTED]"}),
	}
	result, findings, blockErr := ScanString("token=abc123supersecret", rules)
	if blockErr != nil {
		t.Fatalf("unexpected block: %v", blockErr)
	}
	if result != "token=[REDACTED]" {
		t.Errorf("unexpected redaction result: %q", result)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %+v", findings)
	}
	if strings.Contains(findings[0].Masked, "abc123supersecret") {
		t.Errorf("masked preview leaked the raw secret: %q", findings[0].Masked)
	}
}

func TestScanString_WarnDoesNotRewrite(t *testing.T) {
	rules := []Rule{
		mustRule(t, RawRule{Name: "email", Pattern: `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`, Action: "warn"}),
	}
	original := "contact me at jane@example.com please"
	result, findings, blockErr := ScanString(original, rules)
	if blockErr != nil {
		t.Fatalf("unexpected block: %v", blockErr)
	}
	if result != original {
		t.Errorf("warn should not rewrite text; got %q", result)
	}
	if len(findings) != 1 || findings[0].Action != ActionWarn {
		t.Fatalf("expected one warn finding, got %+v", findings)
	}
}

func TestScanString_DisabledRuleIgnored(t *testing.T) {
	enabled := false
	rules := []Rule{
		mustRule(t, RawRule{Name: "aws-key", Pattern: `AKIA[0-9A-Z]{16}`, Action: "block", Enabled: &enabled}),
	}
	result, findings, blockErr := ScanString("AKIAABCDEFGHIJKLMNOP", rules)
	if blockErr != nil {
		t.Fatalf("disabled rule should never block, got %v", blockErr)
	}
	if len(findings) != 0 {
		t.Fatalf("disabled rule should produce no findings, got %+v", findings)
	}
	if result != "AKIAABCDEFGHIJKLMNOP" {
		t.Errorf("expected unmodified text, got %q", result)
	}
}

func TestScanString_EntropyCatchesUnnamedSecret(t *testing.T) {
	rules := []Rule{
		mustRule(t, RawRule{Name: "entropy", Type: "entropy", MinEntropy: 3.5, MinLength: 16, Action: "warn"}),
	}
	// A long, high-randomness token with no dedicated pattern rule.
	result, findings, blockErr := ScanString("blob: 8fJ3kLp9QzR2mN7wXcV5tYbA1dEsG6hU", rules)
	if blockErr != nil {
		t.Fatalf("unexpected block: %v", blockErr)
	}
	if result == "" {
		t.Fatalf("entropy warn must not blank the text")
	}
	if len(findings) != 1 {
		t.Fatalf("expected one entropy finding, got %+v", findings)
	}
}

func TestScanString_EntropyIgnoresOrdinaryWords(t *testing.T) {
	rules := []Rule{
		mustRule(t, RawRule{Name: "entropy", Type: "entropy", MinEntropy: 3.5, MinLength: 16, Action: "warn"}),
	}
	_, findings, _ := ScanString("this is a perfectly ordinary english sentence with no secrets in it at all", rules)
	if len(findings) != 0 {
		t.Errorf("expected no entropy findings on ordinary prose, got %+v", findings)
	}
}

func TestScanValue_RecursesThroughJSONAndBlocks(t *testing.T) {
	rules := []Rule{
		mustRule(t, RawRule{Name: "aws-key", Pattern: `AKIA[0-9A-Z]{16}`, Action: "block"}),
	}
	payload := map[string]any{
		"command": "curl -H 'x-key: AKIAABCDEFGHIJKLMNOP'",
		"nested":  []any{"fine", map[string]any{"still fine": "yes"}},
	}
	_, _, blockErr := ScanValue(payload, rules)
	if blockErr == nil {
		t.Fatalf("expected the nested secret to trigger a block")
	}
}

func TestScanValue_RecursesThroughJSONAndRedacts(t *testing.T) {
	rules := []Rule{
		mustRule(t, RawRule{Name: "secret-assign", Pattern: `(token)\s*=\s*\S+`, Flags: "i", Action: "redact", Replacement: "$1=[REDACTED]"}),
	}
	payload := map[string]any{
		"args": []any{"token=abc123supersecret", "--verbose"},
	}
	result, _, blockErr := ScanValue(payload, rules)
	if blockErr != nil {
		t.Fatalf("unexpected block: %v", blockErr)
	}
	m := result.(map[string]any)
	args := m["args"].([]any)
	if args[0] != "token=[REDACTED]" {
		t.Errorf("expected redaction inside nested array, got %+v", args)
	}
	if args[1] != "--verbose" {
		t.Errorf("unrelated value should pass through unchanged, got %q", args[1])
	}
}

func TestMask_NeverLeaksRawSecret(t *testing.T) {
	cases := []string{
		"AKIAABCDEFGHIJKLMNOP",
		"short",
		"gh_abcdefghijklmnopqrstuvwxyz0123456789",
	}
	for _, c := range cases {
		masked := Mask(c)
		if masked == c {
			t.Errorf("mask returned the raw value unchanged for %q", c)
		}
		if len(c) > 6 && strings.Contains(masked, c[4:]) {
			t.Errorf("masked value %q still contains raw suffix of %q", masked, c)
		}
	}
}

func TestCompileRule_RejectsInvalidAction(t *testing.T) {
	_, err := CompileRule(RawRule{Name: "bad", Pattern: "x", Action: "delete-everything"})
	if err == nil {
		t.Fatal("expected an error for an invalid action")
	}
}

func TestCompileRule_RejectsMissingPattern(t *testing.T) {
	_, err := CompileRule(RawRule{Name: "bad", Action: "warn"})
	if err == nil {
		t.Fatal("expected an error for a pattern-type rule with no pattern")
	}
}
