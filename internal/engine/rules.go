// Package engine holds the rule model and the scanning logic shared by every
// agent adapter: compile rules once, then call Scan against whatever text or
// JSON payload that adapter's hook handed it.
package engine

import (
	"fmt"
	"regexp"

	"gopkg.in/yaml.v3"
)

type RuleType string

const (
	TypePattern RuleType = "pattern"
	TypeEntropy RuleType = "entropy"
)

type Action string

const (
	ActionBlock  Action = "block"
	ActionWarn   Action = "warn"
	ActionRedact Action = "redact"
)

type Scope string

const (
	ScopeTeam  Scope = "team"
	ScopeLocal Scope = "local"
)

// RawRule is the shape a rule takes in rules.yaml / rules.local.yaml, and the
// shape the dashboard API accepts/returns before compilation.
type RawRule struct {
	Name        string  `yaml:"name" json:"name"`
	Description string  `yaml:"description" json:"description"`
	Type        string  `yaml:"type" json:"type"`
	Pattern     string  `yaml:"pattern" json:"pattern"`
	Flags       string  `yaml:"flags" json:"flags"`
	Action      string  `yaml:"action" json:"action"`
	Replacement string  `yaml:"replacement" json:"replacement"`
	MinEntropy  float64 `yaml:"minEntropy" json:"minEntropy"`
	MinLength   int     `yaml:"minLength" json:"minLength"`
	Enabled     *bool   `yaml:"enabled" json:"enabled"`
	Enforced    bool    `yaml:"enforced" json:"enforced"`
	Scope       string  `yaml:"scope" json:"scope"`
}

// Rule is a compiled, ready-to-evaluate rule.
type Rule struct {
	Name        string
	Description string
	Type        RuleType
	Regex       *regexp.Regexp
	Action      Action
	Replacement string
	MinEntropy  float64
	MinLength   int
	Enabled     bool
	Enforced    bool
	Scope       Scope
}

type rulesFile struct {
	Rules []RawRule `yaml:"rules"`
}

// LoadRawRules parses a rules.yaml-shaped file without compiling it — used
// for the one-time seed into the rules table (see store.SeedTeamRules).
func LoadRawRules(data []byte) ([]RawRule, error) {
	var f rulesFile
	if err := yaml.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parsing rules yaml: %w", err)
	}
	return f.Rules, nil
}

// CompileRule validates and compiles a single raw rule. Shared by the YAML
// loader, the DB row loader, and the dashboard's "validate before save" path.
func CompileRule(raw RawRule) (Rule, error) {
	name := raw.Name
	if name == "" {
		return Rule{}, fmt.Errorf("rule is missing a name")
	}

	ruleType := RuleType(raw.Type)
	if ruleType == "" {
		ruleType = TypePattern
	}
	if ruleType != TypePattern && ruleType != TypeEntropy {
		return Rule{}, fmt.Errorf("rule %q has invalid type %q (expected pattern|entropy)", name, raw.Type)
	}

	action := Action(raw.Action)
	if action == "" {
		action = ActionWarn
	}
	if action != ActionBlock && action != ActionWarn && action != ActionRedact {
		return Rule{}, fmt.Errorf("rule %q has invalid action %q (expected block|warn|redact)", name, raw.Action)
	}

	scope := Scope(raw.Scope)
	if scope == "" {
		scope = ScopeTeam
	}
	if scope != ScopeTeam && scope != ScopeLocal {
		return Rule{}, fmt.Errorf("rule %q has invalid scope %q (expected team|local)", name, raw.Scope)
	}

	enabled := true
	if raw.Enabled != nil {
		enabled = *raw.Enabled
	}

	replacement := raw.Replacement
	if replacement == "" {
		replacement = "[REDACTED]"
	}

	compiled := Rule{
		Name:        name,
		Description: raw.Description,
		Type:        ruleType,
		Action:      action,
		Replacement: replacement,
		Enabled:     enabled,
		Enforced:    raw.Enforced,
		Scope:       scope,
	}

	switch ruleType {
	case TypePattern:
		if raw.Pattern == "" {
			return Rule{}, fmt.Errorf("rule %q is missing a pattern", name)
		}
		pattern := raw.Pattern
		if raw.Flags != "" {
			pattern = fmt.Sprintf("(?%s)%s", raw.Flags, pattern)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return Rule{}, fmt.Errorf("rule %q has an invalid pattern: %w", name, err)
		}
		compiled.Regex = re
	case TypeEntropy:
		compiled.MinEntropy = raw.MinEntropy
		if compiled.MinEntropy == 0 {
			compiled.MinEntropy = 3.5
		}
		compiled.MinLength = raw.MinLength
		if compiled.MinLength == 0 {
			compiled.MinLength = 20
		}
	}

	return compiled, nil
}

// CompileRules compiles a batch, collecting the first error (a rule stored
// in the DB should never fail to compile since it passed CompileRule at
// write time — this is defensive, not expected to fire in normal operation).
func CompileRules(raws []RawRule) ([]Rule, error) {
	rules := make([]Rule, 0, len(raws))
	for _, raw := range raws {
		r, err := CompileRule(raw)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}
