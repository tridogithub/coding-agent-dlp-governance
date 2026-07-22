package store

import (
	"testing"

	"github.com/tridv/guardctl/internal/engine"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("opening in-memory store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSeedTeamRules_OnlySeedsOnce(t *testing.T) {
	s := openTestStore(t)
	raws := []engine.RawRule{
		{Name: "aws-key", Pattern: `AKIA[0-9A-Z]{16}`, Action: "block", Enforced: true},
		{Name: "email", Pattern: `[a-z]+@[a-z]+\.com`, Action: "warn"},
	}
	if skipped, err := s.SeedTeamRules(raws); err != nil || len(skipped) != 0 {
		t.Fatalf("unexpected seed result: skipped=%v err=%v", skipped, err)
	}
	count, _ := s.CountRules()
	if count != 2 {
		t.Fatalf("expected 2 rules after seed, got %d", count)
	}

	// Second seed call must be a no-op even with different rules.
	if _, err := s.SeedTeamRules([]engine.RawRule{{Name: "other", Pattern: "x", Action: "warn"}}); err != nil {
		t.Fatalf("second seed call errored: %v", err)
	}
	count, _ = s.CountRules()
	if count != 2 {
		t.Fatalf("expected seed to be a no-op the second time, got %d rules", count)
	}
}

func TestSeedTeamRules_SkipsInvalidRuleWithoutFailingOthers(t *testing.T) {
	s := openTestStore(t)
	raws := []engine.RawRule{
		{Name: "bad", Pattern: "(unclosed", Action: "warn"},
		{Name: "good", Pattern: "ok", Action: "warn"},
	}
	skipped, err := s.SeedTeamRules(raws)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(skipped) != 1 {
		t.Fatalf("expected exactly one skipped rule, got %v", skipped)
	}
	count, _ := s.CountRules()
	if count != 1 {
		t.Fatalf("expected the good rule to still be seeded, got %d rules", count)
	}
}

func TestUpdateRule_EnforcedCannotBeDisabled(t *testing.T) {
	s := openTestStore(t)
	created, err := s.InsertRule(engine.RawRule{Name: "aws-key", Pattern: "AKIA.*", Action: "block", Enforced: true})
	if err != nil {
		t.Fatalf("insert failed: %v", err)
	}
	disabled := false
	_, _, err = s.UpdateRule(created.ID, engine.RawRule{Enabled: &disabled})
	if err == nil {
		t.Fatal("expected an error disabling an enforced rule")
	}

	// Downgrading the action, though, must be allowed.
	_, after, err := s.UpdateRule(created.ID, engine.RawRule{Action: "warn"})
	if err != nil {
		t.Fatalf("expected downgrading action to succeed, got %v", err)
	}
	if after.Action != "warn" {
		t.Errorf("expected action to be downgraded to warn, got %q", after.Action)
	}
}

func TestUpdateRule_NonEnforcedCanBeDisabled(t *testing.T) {
	s := openTestStore(t)
	created, err := s.InsertRule(engine.RawRule{Name: "email", Pattern: "@", Action: "warn"})
	if err != nil {
		t.Fatalf("insert failed: %v", err)
	}
	disabled := false
	_, after, err := s.UpdateRule(created.ID, engine.RawRule{Enabled: &disabled})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if after.Enabled {
		t.Error("expected rule to be disabled")
	}
}

func TestDeleteRule_EnforcedCannotBeDeleted(t *testing.T) {
	s := openTestStore(t)
	created, _ := s.InsertRule(engine.RawRule{Name: "aws-key", Pattern: "AKIA.*", Action: "block", Enforced: true})
	if _, err := s.DeleteRule(created.ID); err == nil {
		t.Fatal("expected deleting an enforced rule to fail")
	}
}

func TestRecordFinding_NeverStoresRawValueColumn(t *testing.T) {
	s := openTestStore(t)
	if err := s.RecordFinding("claude-code", "pre-tool-use", "Bash", "block", "aws-key", 1, "AKIA************"); err != nil {
		t.Fatalf("recording finding failed: %v", err)
	}
	rows, total, err := s.ListFindings(ListFindingsParams{})
	if err != nil {
		t.Fatalf("listing findings failed: %v", err)
	}
	if total != 1 || len(rows) != 1 {
		t.Fatalf("expected 1 finding, got total=%d rows=%d", total, len(rows))
	}
	if rows[0].MaskedPreview != "AKIA************" {
		t.Errorf("unexpected masked preview stored: %q", rows[0].MaskedPreview)
	}
}

func TestRecordFinding_AcceptsEveryDecisionTheEngineCanProduce(t *testing.T) {
	// Regression test: the findings.decision CHECK constraint must accept
	// every value engine.Action can hold, or RecordFinding silently fails
	// on whichever one is missing (this bit us for "redact").
	s := openTestStore(t)
	for _, decision := range []string{"allow", "warn", "redact", "block"} {
		if err := s.RecordFinding("claude-code", "pre-tool-use", "Bash", engine.Action(decision), "some-rule", 1, "ab**********"); err != nil {
			t.Errorf("RecordFinding rejected decision %q: %v", decision, err)
		}
	}
	_, total, err := s.ListFindings(ListFindingsParams{})
	if err != nil {
		t.Fatalf("listing findings failed: %v", err)
	}
	if total != 4 {
		t.Errorf("expected all 4 decisions to be recorded, got %d", total)
	}
}

func TestAllCompiledRules_ExcludesDisabled(t *testing.T) {
	s := openTestStore(t)
	s.InsertRule(engine.RawRule{Name: "active", Pattern: "x", Action: "warn"})
	disabled := false
	s.InsertRule(engine.RawRule{Name: "inactive", Pattern: "y", Action: "warn", Enabled: &disabled})
	rules, err := s.AllCompiledRules()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 1 || rules[0].Name != "active" {
		t.Fatalf("expected only the active rule to compile, got %+v", rules)
	}
}
