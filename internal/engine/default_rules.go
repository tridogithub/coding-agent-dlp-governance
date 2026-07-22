package engine

import _ "embed"

//go:embed rules.yaml
var defaultRulesYAML []byte

// DefaultRules returns the team-managed default ruleset baked into the
// binary at build time — so a downloaded guardctl needs no separate rules
// file alongside it to have sane defaults. Seeded into the DB once on
// first run (see store.SeedTeamRules).
func DefaultRules() ([]RawRule, error) {
	return LoadRawRules(defaultRulesYAML)
}
