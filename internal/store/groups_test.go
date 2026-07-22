package store

import (
	"testing"

	"github.com/tridv/guardctl/internal/engine"
)

func TestCompiledRulesForGroups_NoGroupsMeansAllEnabled(t *testing.T) {
	s := openTestStore(t)
	s.InsertRule(engine.RawRule{Name: "a", Pattern: "x", Action: "warn"})
	s.InsertRule(engine.RawRule{Name: "b", Pattern: "y", Action: "warn"})

	rules, err := s.CompiledRulesForGroups(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("expected both rules with no group filter, got %d", len(rules))
	}
}

func TestCompiledRulesForGroups_StrictAllowlist(t *testing.T) {
	s := openTestStore(t)
	strict, err := s.CreateGroup("strict", "high-confidence only")
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	inGroup, err := s.InsertRule(engine.RawRule{Name: "aws-key", Pattern: "AKIA.*", Action: "block"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.InsertRule(engine.RawRule{Name: "email", Pattern: "@", Action: "warn"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetRuleGroups(inGroup.ID, []int64{strict.ID}); err != nil {
		t.Fatalf("setting rule groups: %v", err)
	}

	rules, err := s.CompiledRulesForGroups([]string{"strict"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 1 || rules[0].Name != "aws-key" {
		t.Fatalf("expected only the grouped rule (strict allowlist, not additive), got %+v", rules)
	}
}

func TestCompiledRulesForGroups_ExcludesDisabledEvenIfGrouped(t *testing.T) {
	s := openTestStore(t)
	g, _ := s.CreateGroup("strict", "")
	disabled := false
	r, _ := s.InsertRule(engine.RawRule{Name: "aws-key", Pattern: "AKIA.*", Action: "block", Enabled: &disabled})
	s.SetRuleGroups(r.ID, []int64{g.ID})

	rules, err := s.CompiledRulesForGroups([]string{"strict"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rules) != 0 {
		t.Fatalf("expected a disabled rule to be excluded even if grouped, got %+v", rules)
	}
}

func TestSetRuleGroups_ReplacesMembershipWholesale(t *testing.T) {
	s := openTestStore(t)
	g1, _ := s.CreateGroup("g1", "")
	g2, _ := s.CreateGroup("g2", "")
	r, _ := s.InsertRule(engine.RawRule{Name: "rule", Pattern: "x", Action: "warn"})

	if err := s.SetRuleGroups(r.ID, []int64{g1.ID, g2.ID}); err != nil {
		t.Fatal(err)
	}
	rows, _ := s.ListRules()
	if len(rows[0].Groups) != 2 {
		t.Fatalf("expected rule to be in 2 groups, got %v", rows[0].Groups)
	}

	// Replacing with just g1 should drop g2, not accumulate.
	if err := s.SetRuleGroups(r.ID, []int64{g1.ID}); err != nil {
		t.Fatal(err)
	}
	rows, _ = s.ListRules()
	if len(rows[0].Groups) != 1 || rows[0].Groups[0] != "g1" {
		t.Fatalf("expected membership to be replaced, not accumulated; got %v", rows[0].Groups)
	}
}

func TestAddRuleToGroup_DoesNotClobberOtherMemberships(t *testing.T) {
	s := openTestStore(t)
	g1, _ := s.CreateGroup("g1", "")
	g2, _ := s.CreateGroup("g2", "")
	r, _ := s.InsertRule(engine.RawRule{Name: "rule", Pattern: "x", Action: "warn"})

	if err := s.SetRuleGroups(r.ID, []int64{g1.ID}); err != nil {
		t.Fatal(err)
	}
	// Adding to g2 must leave the existing g1 membership intact — this is
	// exactly the "create a group, pick some existing rules" flow, where
	// those rules may already belong to other groups.
	if err := s.AddRuleToGroup(r.ID, g2.ID); err != nil {
		t.Fatalf("AddRuleToGroup failed: %v", err)
	}
	rows, _ := s.ListRules()
	if len(rows[0].Groups) != 2 {
		t.Fatalf("expected the rule to be in both g1 and g2, got %v", rows[0].Groups)
	}

	// Idempotent: adding the same membership again must not error or duplicate.
	if err := s.AddRuleToGroup(r.ID, g2.ID); err != nil {
		t.Fatalf("re-adding an existing membership should be a no-op, got: %v", err)
	}
	rows, _ = s.ListRules()
	if len(rows[0].Groups) != 2 {
		t.Fatalf("expected membership to stay at 2 after a duplicate add, got %v", rows[0].Groups)
	}
}

func TestDeleteGroup_RemovesMembershipButNotTheRule(t *testing.T) {
	s := openTestStore(t)
	g, _ := s.CreateGroup("temp", "")
	r, _ := s.InsertRule(engine.RawRule{Name: "rule", Pattern: "x", Action: "warn"})
	s.SetRuleGroups(r.ID, []int64{g.ID})

	if err := s.DeleteGroup(g.ID); err != nil {
		t.Fatalf("deleting group: %v", err)
	}
	rows, err := s.ListRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("expected the rule to survive group deletion, got %d rules", len(rows))
	}
	if len(rows[0].Groups) != 0 {
		t.Errorf("expected membership to be cleared after group deletion, got %v", rows[0].Groups)
	}
}
