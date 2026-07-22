package dashboard

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/tridv/guardctl/internal/auth"
	"github.com/tridv/guardctl/internal/engine"
	"github.com/tridv/guardctl/internal/store"
)

func sendJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func sendErr(w http.ResponseWriter, status int, msg string) {
	sendJSON(w, status, map[string]string{"error": msg})
}

type ruleTestRequest struct {
	engine.RawRule
	SampleText string `json:"sampleText"`
}

type ruleTestResponse struct {
	Matched    bool   `json:"matched"`
	MatchCount int    `json:"matchCount"`
	ResultText string `json:"resultText,omitempty"`
	WouldBlock bool   `json:"wouldBlock"`
	Error      string `json:"error,omitempty"`
}

// testRuleAgainstSample tries a candidate rule against pasted text without
// persisting anything — the "try before you ship a rule" sandbox from the
// design plan. Mirrors the sibling proxy project's dashboard test endpoint.
func testRuleAgainstSample(raw engine.RawRule, sample string) ruleTestResponse {
	rule, err := engine.CompileRule(raw)
	if err != nil {
		return ruleTestResponse{Error: err.Error()}
	}
	result, findings, blockErr := engine.ScanString(sample, []engine.Rule{rule})
	if blockErr != nil {
		return ruleTestResponse{Matched: true, MatchCount: 1, WouldBlock: true}
	}
	count := 0
	if len(findings) > 0 {
		count = findings[0].Count
	}
	return ruleTestResponse{Matched: count > 0, MatchCount: count, ResultText: result}
}

// NewAPIHandler wires the dashboard's JSON API. Auth is a single shared
// password (see internal/auth) — everything under /api/ except
// login/logout/whoami requires a valid session.
func NewAPIHandler(s *store.Store, password string) http.Handler {
	a := auth.NewStore(password)
	mux := http.NewServeMux()

	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			sendErr(w, 400, "invalid request body")
			return
		}
		sessionID, ok := a.Login(body.Password)
		if !ok {
			sendErr(w, 401, "invalid_password")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: auth.SessionCookieName, Value: sessionID, HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/"})
		sendJSON(w, 200, map[string]bool{"ok": true})
	})

	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) {
		a.Logout(a.ParseSessionID(r))
		http.SetCookie(w, &http.Cookie{Name: auth.SessionCookieName, Value: "", HttpOnly: true, SameSite: http.SameSiteStrictMode, Path: "/", MaxAge: -1})
		sendJSON(w, 200, map[string]bool{"ok": true})
	})

	mux.HandleFunc("GET /api/whoami", func(w http.ResponseWriter, r *http.Request) {
		sendJSON(w, 200, map[string]bool{"authenticated": a.IsValid(a.ParseSessionID(r))})
	})

	requireAuth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !a.IsValid(a.ParseSessionID(r)) {
				sendErr(w, 401, "unauthorized")
				return
			}
			h(w, r)
		}
	}

	mux.HandleFunc("GET /api/findings", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		rows, total, err := s.ListFindings(store.ListFindingsParams{
			Tool: r.URL.Query().Get("tool"), Decision: r.URL.Query().Get("decision"),
			Limit: limit, Offset: offset,
		})
		if err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		sendJSON(w, 200, map[string]any{"items": rows, "total": total})
	}))

	mux.HandleFunc("GET /api/rules", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.ListRules()
		if err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		sendJSON(w, 200, rows)
	}))

	mux.HandleFunc("POST /api/rules", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var raw engine.RawRule
		if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
			sendErr(w, 400, "invalid request body")
			return
		}
		// Rules created through the dashboard are always local — team
		// rules only ever come from rules.yaml's one-time seed.
		raw.Scope = "local"
		if _, err := engine.CompileRule(raw); err != nil {
			sendErr(w, 400, err.Error())
			return
		}
		created, err := s.InsertRule(raw)
		if err != nil {
			sendErr(w, 409, err.Error())
			return
		}
		s.RecordRuleAudit(&created.ID, "create", nil, created)
		sendJSON(w, 201, created)
	}))

	mux.HandleFunc("PUT /api/rules/{id}", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			sendErr(w, 400, "invalid id")
			return
		}
		var patch engine.RawRule
		if err := json.NewDecoder(r.Body).Decode(&patch); err != nil {
			sendErr(w, 400, "invalid request body")
			return
		}
		before, after, err := s.UpdateRule(id, patch)
		if err != nil {
			sendErr(w, 409, err.Error())
			return
		}
		if before == nil {
			sendErr(w, 404, "not_found")
			return
		}
		changeType := "update"
		if patch.Enabled != nil && before.Enabled != after.Enabled {
			if after.Enabled {
				changeType = "enable"
			} else {
				changeType = "disable"
			}
		}
		s.RecordRuleAudit(&id, changeType, before, after)
		sendJSON(w, 200, after)
	}))

	mux.HandleFunc("DELETE /api/rules/{id}", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			sendErr(w, 400, "invalid id")
			return
		}
		before, err := s.DeleteRule(id)
		if err != nil {
			sendErr(w, 409, err.Error())
			return
		}
		if before == nil {
			sendErr(w, 404, "not_found")
			return
		}
		s.RecordRuleAudit(&id, "delete", before, nil)
		sendJSON(w, 200, map[string]bool{"ok": true})
	}))

	mux.HandleFunc("POST /api/rules/test", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var req ruleTestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			sendErr(w, 400, "invalid request body")
			return
		}
		sendJSON(w, 200, testRuleAgainstSample(req.RawRule, req.SampleText))
	}))

	mux.HandleFunc("GET /api/rules/audit", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		rows, err := s.ListRuleAudit(limit)
		if err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		sendJSON(w, 200, rows)
	}))

	mux.HandleFunc("GET /api/groups", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		rows, err := s.ListGroups()
		if err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		sendJSON(w, 200, rows)
	}))

	mux.HandleFunc("POST /api/groups", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name        string `json:"name"`
			Description string `json:"description"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Name == "" {
			sendErr(w, 400, "name is required")
			return
		}
		created, err := s.CreateGroup(body.Name, body.Description)
		if err != nil {
			sendErr(w, 409, err.Error())
			return
		}
		sendJSON(w, 201, created)
	}))

	mux.HandleFunc("DELETE /api/groups/{id}", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			sendErr(w, 400, "invalid id")
			return
		}
		if err := s.DeleteGroup(id); err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		sendJSON(w, 200, map[string]bool{"ok": true})
	}))

	// Additive, single membership — used when creating a group with a
	// pre-selected set of existing rules, so it doesn't clobber those
	// rules' membership in any other group (see SetRuleGroups vs
	// AddRuleToGroup in internal/store/groups.go).
	mux.HandleFunc("PUT /api/rules/{id}/groups/{groupId}", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			sendErr(w, 400, "invalid id")
			return
		}
		groupID, err := strconv.ParseInt(r.PathValue("groupId"), 10, 64)
		if err != nil {
			sendErr(w, 400, "invalid group id")
			return
		}
		if err := s.AddRuleToGroup(id, groupID); err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		sendJSON(w, 200, map[string]bool{"ok": true})
	}))

	// Membership is set wholesale (replace, not diff) — the dashboard's
	// per-rule group chips send the full desired set on every toggle.
	mux.HandleFunc("PUT /api/rules/{id}/groups", requireAuth(func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			sendErr(w, 400, "invalid id")
			return
		}
		var body struct {
			GroupIDs []int64 `json:"groupIds"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			sendErr(w, 400, "invalid request body")
			return
		}
		if err := s.SetRuleGroups(id, body.GroupIDs); err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		after, err := s.GetRule(id)
		if err != nil {
			sendErr(w, 500, err.Error())
			return
		}
		if after == nil {
			sendErr(w, 404, "not_found")
			return
		}
		sendJSON(w, 200, after)
	}))

	return mux
}
