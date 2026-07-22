package engine

import (
	"math"
	"regexp"
	"strings"
)

// Finding is what gets logged and shown in the dashboard — never the raw
// matched value, only a masked preview (see mask.go).
type Finding struct {
	RuleName string
	Action   Action
	Count    int
	Masked   string
}

// BlockedError is returned (never a Go panic) when a block rule matches,
// short-circuiting the rest of the scan — mirrors the proxy project's
// BlockedError short-circuit in dlp.js.
type BlockedError struct {
	RuleName string
}

func (e *BlockedError) Error() string {
	return "blocked by rule " + e.RuleName
}

var tokenSplitter = regexp.MustCompile(`[\s"'` + "`" + `,;(){}\[\]<>]+`)

// shannonEntropy computes entropy in bits/char — the same signal gitleaks
// uses to flag high-randomness strings that don't match a named pattern.
func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	counts := make(map[rune]int)
	for _, r := range s {
		counts[r]++
	}
	total := float64(len(s))
	var entropy float64
	for _, c := range counts {
		p := float64(c) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ScanString applies every enabled rule to a single string, returning the
// (possibly redacted) result and the findings recorded. A matched "block"
// rule short-circuits immediately: no further rules run, and result is "".
func ScanString(text string, rules []Rule) (result string, findings []Finding, blockErr *BlockedError) {
	if text == "" {
		return text, nil, nil
	}
	result = text

	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}

		switch rule.Type {
		case TypePattern:
			matches := rule.Regex.FindAllString(result, -1)
			if len(matches) == 0 {
				continue
			}
			masked := Mask(matches[0])
			findings = append(findings, Finding{RuleName: rule.Name, Action: rule.Action, Count: len(matches), Masked: masked})
			if rule.Action == ActionBlock {
				return "", findings, &BlockedError{RuleName: rule.Name}
			}
			if rule.Action == ActionRedact {
				result = rule.Regex.ReplaceAllString(result, rule.Replacement)
			}

		case TypeEntropy:
			tokens := tokenSplitter.Split(result, -1)
			var hit string
			count := 0
			for _, tok := range tokens {
				if len(tok) < rule.MinLength {
					continue
				}
				if shannonEntropy(tok) >= rule.MinEntropy {
					count++
					if hit == "" {
						hit = tok
					}
				}
			}
			if count == 0 {
				continue
			}
			findings = append(findings, Finding{RuleName: rule.Name, Action: rule.Action, Count: count, Masked: Mask(hit)})
			if rule.Action == ActionBlock {
				return "", findings, &BlockedError{RuleName: rule.Name}
			}
			// Entropy rules never redact: without a precise match span,
			// rewriting risks mangling unrelated text. Warn-only by design.
		}
	}

	return result, findings, nil
}

// ScanValue recursively walks an arbitrary JSON-decoded value (the shape a
// hook payload's tool_input/tool_output arrives in) applying ScanString to
// every string leaf. Mirrors deepTransform in the proxy project's dlp.js.
func ScanValue(value any, rules []Rule) (result any, findings []Finding, blockErr *BlockedError) {
	switch v := value.(type) {
	case string:
		return ScanString(v, rules)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			r, f, be := ScanValue(item, rules)
			if be != nil {
				return nil, findings, be
			}
			out[i] = r
			findings = append(findings, f...)
		}
		return out, findings, nil
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			r, f, be := ScanValue(item, rules)
			if be != nil {
				return nil, findings, be
			}
			out[k] = r
			findings = append(findings, f...)
		}
		return out, findings, nil
	default:
		return value, nil, nil
	}
}

// HasBlockingMatch is a convenience for adapters that only need a yes/no
// decision (e.g. a prompt-submit hook that can't rewrite text anyway).
func HasBlockingMatch(text string, rules []Rule) (blocked bool, findings []Finding) {
	_, findings, blockErr := ScanString(text, rules)
	return blockErr != nil, findings
}

// JoinRuleNames is a small formatting helper for hook stderr/warning messages.
func JoinRuleNames(findings []Finding) string {
	names := make([]string, len(findings))
	for i, f := range findings {
		names[i] = f.RuleName
	}
	return strings.Join(names, ", ")
}
