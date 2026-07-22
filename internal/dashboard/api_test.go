package dashboard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"

	"github.com/tridv/guardctl/internal/store"
)

func newTestServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("opening store: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	handler := NewAPIHandler(s, "correct-horse")
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	return ts, s
}

func doJSON(t *testing.T, client *http.Client, method, url string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, &buf)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("content-type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res, out
}

func TestAPI_RequiresAuthOnProtectedEndpoints(t *testing.T) {
	ts, _ := newTestServer(t)
	client := &http.Client{}
	res, body := doJSON(t, client, "GET", ts.URL+"/api/findings", nil)
	if res.StatusCode != 401 {
		t.Fatalf("expected 401 without a session, got %d (%v)", res.StatusCode, body)
	}
}

func TestAPI_LoginThenAccessProtectedEndpoint(t *testing.T) {
	ts, _ := newTestServer(t)
	jar, _ := cookieJar()
	client := &http.Client{Jar: jar}

	res, _ := doJSON(t, client, "POST", ts.URL+"/api/login", map[string]string{"password": "wrong"})
	if res.StatusCode != 401 {
		t.Fatalf("expected 401 on wrong password, got %d", res.StatusCode)
	}

	res, _ = doJSON(t, client, "POST", ts.URL+"/api/login", map[string]string{"password": "correct-horse"})
	if res.StatusCode != 200 {
		t.Fatalf("expected 200 on correct password, got %d", res.StatusCode)
	}

	res, body := doJSON(t, client, "GET", ts.URL+"/api/findings", nil)
	if res.StatusCode != 200 {
		t.Fatalf("expected 200 with a valid session, got %d (%v)", res.StatusCode, body)
	}
}

func TestAPI_CreateRuleThenEnforcedRuleCannotBeDisabled(t *testing.T) {
	ts, s := newTestServer(t)
	jar, _ := cookieJar()
	client := &http.Client{Jar: jar}
	doJSON(t, client, "POST", ts.URL+"/api/login", map[string]string{"password": "correct-horse"})

	res, created := doJSON(t, client, "POST", ts.URL+"/api/rules", map[string]any{
		"name": "aws-key", "pattern": "AKIA[0-9A-Z]{16}", "action": "block", "enforced": true,
	})
	if res.StatusCode != 201 {
		t.Fatalf("expected 201 creating a rule, got %d (%v)", res.StatusCode, created)
	}

	// The dashboard always creates rules as local scope, even if the client
	// sends enforced:true — enforced status only ever comes from the team
	// rules.yaml seed, not something the API lets you self-assign.
	rows, err := s.ListRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Scope != "local" {
		t.Fatalf("expected the created rule to be scope=local, got %+v", rows)
	}
}

func TestAPI_RuleTestSandboxNeverPersistsAnything(t *testing.T) {
	ts, s := newTestServer(t)
	jar, _ := cookieJar()
	client := &http.Client{Jar: jar}
	doJSON(t, client, "POST", ts.URL+"/api/login", map[string]string{"password": "correct-horse"})

	res, body := doJSON(t, client, "POST", ts.URL+"/api/rules/test", map[string]any{
		"name": "sandbox-rule", "pattern": "AKIA[0-9A-Z]{16}", "action": "block", "sampleText": "key AKIAABCDEFGHIJKLMNOP here",
	})
	if res.StatusCode != 200 {
		t.Fatalf("expected 200, got %d (%v)", res.StatusCode, body)
	}
	if body["wouldBlock"] != true {
		t.Errorf("expected wouldBlock=true, got %+v", body)
	}
	count, _ := s.CountRules()
	if count != 0 {
		t.Errorf("expected the sandbox test to persist nothing, got %d rules stored", count)
	}
}

func TestAPI_GroupsCreateAssignAndFilterHooksScan(t *testing.T) {
	ts, s := newTestServer(t)
	jar, _ := cookieJar()
	client := &http.Client{Jar: jar}
	doJSON(t, client, "POST", ts.URL+"/api/login", map[string]string{"password": "correct-horse"})

	res, group := doJSON(t, client, "POST", ts.URL+"/api/groups", map[string]string{"name": "strict", "description": "high confidence only"})
	if res.StatusCode != 201 {
		t.Fatalf("expected 201 creating a group, got %d (%v)", res.StatusCode, group)
	}
	groupID := int64(group["id"].(float64))

	_, ruleBody := doJSON(t, client, "POST", ts.URL+"/api/rules", map[string]any{
		"name": "aws-key", "pattern": "AKIA[0-9A-Z]{16}", "action": "block",
	})
	ruleID := int64(ruleBody["id"].(float64))

	res, _ = doJSON(t, client, "PUT", fmt.Sprintf("%s/api/rules/%d/groups", ts.URL, ruleID), map[string]any{
		"groupIds": []int64{groupID},
	})
	if res.StatusCode != 200 {
		t.Fatalf("expected 200 assigning rule to group, got %d", res.StatusCode)
	}

	// The store-level filter (what the CLI actually calls per-hook) should
	// now return only this rule when scoped to "strict".
	rules, err := s.CompiledRulesForGroups([]string{"strict"})
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 1 || rules[0].Name != "aws-key" {
		t.Fatalf("expected the group-scoped hook to see only the assigned rule, got %+v", rules)
	}

	res, _ = doJSON(t, client, "DELETE", fmt.Sprintf("%s/api/groups/%d", ts.URL, groupID), nil)
	if res.StatusCode != 200 {
		t.Fatalf("expected 200 deleting group, got %d", res.StatusCode)
	}
	count, _ := s.CountRules()
	if count != 1 {
		t.Errorf("expected the rule to survive group deletion, got %d rules", count)
	}
}

func TestAPI_GroupsRequireAuth(t *testing.T) {
	ts, _ := newTestServer(t)
	client := &http.Client{}
	res, _ := doJSON(t, client, "GET", ts.URL+"/api/groups", nil)
	if res.StatusCode != 401 {
		t.Fatalf("expected 401 without a session, got %d", res.StatusCode)
	}
}

func cookieJar() (http.CookieJar, error) {
	return cookiejar.New(nil)
}
