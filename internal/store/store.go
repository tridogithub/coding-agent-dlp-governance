// Package store wraps the local SQLite database — findings, rules, and the
// rule audit trail. Pure-Go driver (modernc.org/sqlite), WAL mode so the
// hook CLI (writer) and the dashboard (reader) can touch the file
// concurrently without SQLITE_BUSY, same reasoning as the sibling proxy
// project's db.js.
package store

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tridv/guardctl/internal/engine"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

type Store struct {
	db *sql.DB
}

func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return nil, fmt.Errorf("creating db directory: %w", err)
		}
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("opening db: %w", err)
	}
	// Concurrent writers (multiple hook invocations) + the dashboard reading
	// at the same time is the normal operating condition for this tool.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA journal_mode = WAL;"); err != nil {
		return nil, fmt.Errorf("enabling WAL: %w", err)
	}
	// Needed for rule_group_members' ON DELETE CASCADE to actually cascade —
	// SQLite ignores FK constraints unless this is turned on per-connection.
	if _, err := db.Exec("PRAGMA foreign_keys = ON;"); err != nil {
		return nil, fmt.Errorf("enabling foreign keys: %w", err)
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		return nil, fmt.Errorf("applying schema: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

// --- Findings ---

func (s *Store) RecordFinding(tool, hookEvent, toolName string, decision engine.Action, ruleName string, count int, masked string) error {
	_, err := s.db.Exec(
		`INSERT INTO findings (ts, tool, hook_event, tool_name, decision, rule_name, match_count, masked_preview)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		time.Now().UTC().Format(time.RFC3339), tool, hookEvent, toolName, decision, ruleName, count, masked,
	)
	return err
}

type FindingRow struct {
	ID            int64  `json:"id"`
	TS            string `json:"ts"`
	Tool          string `json:"tool"`
	HookEvent     string `json:"hookEvent"`
	ToolName      string `json:"toolName"`
	Decision      string `json:"decision"`
	RuleName      string `json:"ruleName"`
	MatchCount    int    `json:"matchCount"`
	MaskedPreview string `json:"maskedPreview"`
}

type ListFindingsParams struct {
	Tool     string
	Decision string
	Limit    int
	Offset   int
}

func (s *Store) ListFindings(p ListFindingsParams) ([]FindingRow, int, error) {
	where := ""
	args := []any{}
	conds := []string{}
	if p.Tool != "" {
		conds = append(conds, "tool = ?")
		args = append(args, p.Tool)
	}
	if p.Decision != "" {
		conds = append(conds, "decision = ?")
		args = append(args, p.Decision)
	}
	if len(conds) > 0 {
		where = "WHERE " + conds[0]
		for _, c := range conds[1:] {
			where += " AND " + c
		}
	}

	limit := p.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	var total int
	countArgs := append([]any{}, args...)
	if err := s.db.QueryRow(fmt.Sprintf("SELECT COUNT(*) FROM findings %s", where), countArgs...).Scan(&total); err != nil {
		return nil, 0, err
	}

	queryArgs := append(append([]any{}, args...), limit, p.Offset)
	rows, err := s.db.Query(
		fmt.Sprintf(`SELECT id, ts, tool, hook_event, COALESCE(tool_name, ''), decision, rule_name, match_count, masked_preview
		             FROM findings %s ORDER BY id DESC LIMIT ? OFFSET ?`, where),
		queryArgs...,
	)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	out := []FindingRow{}
	for rows.Next() {
		var f FindingRow
		if err := rows.Scan(&f.ID, &f.TS, &f.Tool, &f.HookEvent, &f.ToolName, &f.Decision, &f.RuleName, &f.MatchCount, &f.MaskedPreview); err != nil {
			return nil, 0, err
		}
		out = append(out, f)
	}
	return out, total, rows.Err()
}

// --- Rules ---

type RuleRow struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Pattern     string   `json:"pattern"`
	Flags       string   `json:"flags"`
	Action      string   `json:"action"`
	Replacement string   `json:"replacement"`
	MinEntropy  float64  `json:"minEntropy"`
	MinLength   int      `json:"minLength"`
	Enabled     bool     `json:"enabled"`
	Enforced    bool     `json:"enforced"`
	Scope       string   `json:"scope"`
	CreatedAt   string   `json:"createdAt"`
	UpdatedAt   string   `json:"updatedAt"`
	Groups      []string `json:"groups"`
}

func (r RuleRow) ToRaw() engine.RawRule {
	enabled := r.Enabled
	return engine.RawRule{
		Name: r.Name, Description: r.Description, Type: r.Type, Pattern: r.Pattern,
		Flags: r.Flags, Action: r.Action, Replacement: r.Replacement,
		MinEntropy: r.MinEntropy, MinLength: r.MinLength, Enabled: &enabled,
		Enforced: r.Enforced, Scope: r.Scope,
	}
}

func (s *Store) CountRules() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM rules").Scan(&n)
	return n, err
}

// SeedTeamRules imports rules.yaml once, only when the rules table is
// empty — after that the DB is authoritative, same "seed once" model as
// the sibling proxy project. An invalid rule in the seed file is skipped
// and reported, not fatal to the rest.
func (s *Store) SeedTeamRules(raws []engine.RawRule) (skipped []string, err error) {
	count, err := s.CountRules()
	if err != nil {
		return nil, err
	}
	if count > 0 {
		return nil, nil
	}
	for _, raw := range raws {
		if raw.Scope == "" {
			raw.Scope = string(engine.ScopeTeam)
		}
		if _, err := engine.CompileRule(raw); err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %s", raw.Name, err))
			continue
		}
		if _, err := s.InsertRule(raw); err != nil {
			skipped = append(skipped, fmt.Sprintf("%s: %s", raw.Name, err))
		}
	}
	return skipped, nil
}

func (s *Store) ListRules() ([]RuleRow, error) {
	rows, err := s.db.Query(`SELECT r.id, r.name, r.description, r.type, COALESCE(r.pattern,''), COALESCE(r.flags,''), r.action,
	                                 COALESCE(r.replacement,''), COALESCE(r.min_entropy,0), COALESCE(r.min_length,0),
	                                 r.enabled, r.enforced, r.scope, r.created_at, r.updated_at,
	                                 COALESCE(GROUP_CONCAT(g.name), '')
	                          FROM rules r
	                          LEFT JOIN rule_group_members m ON m.rule_id = r.id
	                          LEFT JOIN rule_groups g ON g.id = m.group_id
	                          GROUP BY r.id
	                          ORDER BY r.scope DESC, r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuleRow{}
	for rows.Next() {
		var r RuleRow
		var enabled, enforced int
		var groupsCSV string
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.Type, &r.Pattern, &r.Flags, &r.Action,
			&r.Replacement, &r.MinEntropy, &r.MinLength, &enabled, &enforced, &r.Scope, &r.CreatedAt, &r.UpdatedAt, &groupsCSV); err != nil {
			return nil, err
		}
		r.Enabled = enabled == 1
		r.Enforced = enforced == 1
		if groupsCSV != "" {
			r.Groups = strings.Split(groupsCSV, ",")
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AllCompiledRules loads every enabled rule and compiles it — the hot path
// every hook invocation calls once before scanning.
func (s *Store) AllCompiledRules() ([]engine.Rule, error) {
	rows, err := s.ListRules()
	if err != nil {
		return nil, err
	}
	var raws []engine.RawRule
	for _, r := range rows {
		if !r.Enabled {
			continue
		}
		raws = append(raws, r.ToRaw())
	}
	return engine.CompileRules(raws)
}

func (s *Store) GetRule(id int64) (*RuleRow, error) {
	rows, err := s.ListRules()
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.ID == id {
			return &r, nil
		}
	}
	return nil, nil
}

func (s *Store) GetRuleByName(name string) (*RuleRow, error) {
	rows, err := s.ListRules()
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if r.Name == name {
			return &r, nil
		}
	}
	return nil, nil
}

func (s *Store) InsertRule(raw engine.RawRule) (*RuleRow, error) {
	if raw.Scope == "" {
		raw.Scope = string(engine.ScopeTeam)
	}
	enabled := true
	if raw.Enabled != nil {
		enabled = *raw.Enabled
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		`INSERT INTO rules (name, description, type, pattern, flags, action, replacement, min_entropy, min_length,
		                     enabled, enforced, scope, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		raw.Name, raw.Description, orDefault(raw.Type, "pattern"), raw.Pattern, raw.Flags, raw.Action,
		orDefault(raw.Replacement, "[REDACTED]"), raw.MinEntropy, raw.MinLength, boolToInt(enabled), boolToInt(raw.Enforced),
		raw.Scope, now, now,
	)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return s.GetRule(id)
}

// UpdateRule enforces the one policy rule that isn't just UI convention:
// an enforced rule can be downgraded (block -> warn) but never disabled
// outright through this API. Disabling it entirely requires editing the
// SQLite file directly — a deliberate, documented limitation.
func (s *Store) UpdateRule(id int64, patch engine.RawRule) (before, after *RuleRow, err error) {
	before, err = s.GetRule(id)
	if err != nil || before == nil {
		return nil, nil, err
	}
	if before.Enforced && patch.Enabled != nil && !*patch.Enabled {
		return before, nil, fmt.Errorf("rule %q is enforced by the team and cannot be disabled — downgrade its action instead", before.Name)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	merged := before.ToRaw()
	if patch.Description != "" {
		merged.Description = patch.Description
	}
	if patch.Pattern != "" {
		merged.Pattern = patch.Pattern
	}
	if patch.Flags != "" {
		merged.Flags = patch.Flags
	}
	if patch.Action != "" {
		merged.Action = patch.Action
	}
	if patch.Replacement != "" {
		merged.Replacement = patch.Replacement
	}
	if patch.MinEntropy != 0 {
		merged.MinEntropy = patch.MinEntropy
	}
	if patch.MinLength != 0 {
		merged.MinLength = patch.MinLength
	}
	if patch.Enabled != nil {
		merged.Enabled = patch.Enabled
	}

	if _, err := engine.CompileRule(merged); err != nil {
		return before, nil, err
	}

	_, err = s.db.Exec(
		`UPDATE rules SET description=?, pattern=?, flags=?, action=?, replacement=?, min_entropy=?, min_length=?,
		                   enabled=?, updated_at=? WHERE id=?`,
		merged.Description, merged.Pattern, merged.Flags, merged.Action, merged.Replacement,
		merged.MinEntropy, merged.MinLength, boolToInt(*merged.Enabled), now, id,
	)
	if err != nil {
		return before, nil, err
	}
	after, err = s.GetRule(id)
	return before, after, err
}

func (s *Store) DeleteRule(id int64) (*RuleRow, error) {
	before, err := s.GetRule(id)
	if err != nil || before == nil {
		return before, err
	}
	if before.Enforced {
		return before, fmt.Errorf("rule %q is enforced by the team and cannot be deleted", before.Name)
	}
	_, err = s.db.Exec("DELETE FROM rules WHERE id = ?", id)
	return before, err
}

func (s *Store) RecordRuleAudit(ruleID *int64, changeType string, before, after *RuleRow) error {
	var beforeJSON, afterJSON []byte
	var err error
	if before != nil {
		beforeJSON, err = json.Marshal(before)
		if err != nil {
			return err
		}
	}
	if after != nil {
		afterJSON, err = json.Marshal(after)
		if err != nil {
			return err
		}
	}
	_, err = s.db.Exec(
		`INSERT INTO rule_audit (rule_id, change_type, before_json, after_json, ts) VALUES (?, ?, ?, ?, ?)`,
		ruleID, changeType, string(beforeJSON), string(afterJSON), time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

type RuleAuditRow struct {
	ID         int64  `json:"id"`
	RuleID     *int64 `json:"ruleId"`
	ChangeType string `json:"changeType"`
	BeforeJSON string `json:"before"`
	AfterJSON  string `json:"after"`
	TS         string `json:"ts"`
}

func (s *Store) ListRuleAudit(limit int) ([]RuleAuditRow, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, rule_id, change_type, COALESCE(before_json,''), COALESCE(after_json,''), ts
	                          FROM rule_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuleAuditRow{}
	for rows.Next() {
		var a RuleAuditRow
		if err := rows.Scan(&a.ID, &a.RuleID, &a.ChangeType, &a.BeforeJSON, &a.AfterJSON, &a.TS); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
