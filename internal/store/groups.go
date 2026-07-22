package store

import (
	"fmt"
	"strings"
	"time"

	"github.com/tridv/guardctl/internal/engine"
)

type GroupRow struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	CreatedAt   string `json:"createdAt"`
}

func (s *Store) ListGroups() ([]GroupRow, error) {
	rows, err := s.db.Query("SELECT id, name, COALESCE(description,''), created_at FROM rule_groups ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []GroupRow{}
	for rows.Next() {
		var g GroupRow
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) CreateGroup(name, description string) (*GroupRow, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec("INSERT INTO rule_groups (name, description, created_at) VALUES (?, ?, ?)", name, description, now)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &GroupRow{ID: id, Name: name, Description: description, CreatedAt: now}, nil
}

// DeleteGroup removes the group and its memberships (ON DELETE CASCADE on
// rule_group_members) — the rules themselves are untouched, they just stop
// being in this group.
func (s *Store) DeleteGroup(id int64) error {
	_, err := s.db.Exec("DELETE FROM rule_groups WHERE id = ?", id)
	return err
}

// SetRuleGroups replaces a rule's group membership wholesale with the given
// group IDs — simpler for the dashboard's toggle-chip UI than diffing.
func (s *Store) SetRuleGroups(ruleID int64, groupIDs []int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.Exec("DELETE FROM rule_group_members WHERE rule_id = ?", ruleID); err != nil {
		return err
	}
	for _, gid := range groupIDs {
		if _, err := tx.Exec("INSERT INTO rule_group_members (rule_id, group_id) VALUES (?, ?)", ruleID, gid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// AddRuleToGroup adds one membership without touching the rule's other
// group memberships — unlike SetRuleGroups (which replaces wholesale), this
// is what "create a group and pick some existing rules for it" needs: it
// must not wipe out those rules' membership in any other group.
func (s *Store) AddRuleToGroup(ruleID, groupID int64) error {
	_, err := s.db.Exec("INSERT OR IGNORE INTO rule_group_members (rule_id, group_id) VALUES (?, ?)", ruleID, groupID)
	return err
}

// CompiledRulesForGroups is the group-aware counterpart to AllCompiledRules.
// No groups requested -> today's behavior, every enabled rule. One or more
// groups requested -> a strict allowlist: only enabled rules that belong to
// at least one of the named groups, nothing else (see schema.sql's comment
// on rule_groups for the reasoning).
func (s *Store) CompiledRulesForGroups(groupNames []string) ([]engine.Rule, error) {
	if len(groupNames) == 0 {
		return s.AllCompiledRules()
	}

	placeholders := make([]string, len(groupNames))
	args := make([]any, len(groupNames))
	for i, name := range groupNames {
		placeholders[i] = "?"
		args[i] = name
	}

	query := fmt.Sprintf(`
		SELECT DISTINCT r.id, r.name, r.description, r.type, COALESCE(r.pattern,''), COALESCE(r.flags,''), r.action,
		                COALESCE(r.replacement,''), COALESCE(r.min_entropy,0), COALESCE(r.min_length,0),
		                r.enabled, r.enforced, r.scope
		FROM rules r
		JOIN rule_group_members m ON m.rule_id = r.id
		JOIN rule_groups g ON g.id = m.group_id
		WHERE g.name IN (%s) AND r.enabled = 1`, strings.Join(placeholders, ","))

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var raws []engine.RawRule
	for rows.Next() {
		var r RuleRow
		var enabled, enforced int
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.Type, &r.Pattern, &r.Flags, &r.Action,
			&r.Replacement, &r.MinEntropy, &r.MinLength, &enabled, &enforced, &r.Scope); err != nil {
			return nil, err
		}
		r.Enabled = enabled == 1
		r.Enforced = enforced == 1
		raws = append(raws, r.ToRaw())
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return engine.CompileRules(raws)
}
