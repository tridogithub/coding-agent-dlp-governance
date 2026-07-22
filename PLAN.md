# Hook-based DLP guardrail for coding agents (`guardctl`, Go)

## Context

The team pastes prompts, lets agents read files, and gets generated output
across several coding agents (Claude Code, GitHub Copilot, Cursor, Codex
CLI) — any of these paths can leak a secret or PII into a model context. A
sibling project in this workspace,
`coding-agent-governance/claude-code-DLP-proxy-server/`, already solves this
for **Claude Code only**, and only via a network reverse proxy
(`ANTHROPIC_BASE_URL`). This new tool takes the complementary approach
agreed on: use each agent's native **hook** mechanism (a local config file →
shell command on event) so it works across tools the proxy can't reach, and
needs no long-running process for most agents' developers to remember to
start.

**Language decision (this revision):** Go, not Node — a hook script runs
synchronously on *every* prompt submit and *every* tool call, so interpreter
startup cost (Node: ~50–100ms) is directly perceptible latency added to
every agent turn. A Go binary starts in low single-digit milliseconds with
no runtime to boot. This means the sibling proxy project's *code* isn't
reused directly (different language) — its **design** is: the rule shape,
the SQLite schema shape, the three-view dashboard (findings / rules / rule
audit), and the shared-password auth model all carry over as the reference
architecture, reimplemented in Go.

Location: `coding-agent-governance/coding-agent-dlp-governance/` (folder
already exists, currently empty).

## Stack

- **Go**, single module, compiled to one static binary (`guardctl`).
- **`net/http`** (stdlib) for the dashboard — no web framework; this is a
  single-user-at-a-time local tool, framework overhead buys nothing here.
- **`embed.FS`** to bundle the dashboard's HTML/CSS/JS *into the binary* —
  `guardctl` stays a single file to distribute, no separate assets folder to
  keep in sync.
- **`modernc.org/sqlite`** (pure Go, no cgo) for storage — keeps the build
  free of a C toolchain requirement on a teammate's machine; a straight cgo
  driver (`mattn/go-sqlite3`) would reintroduce exactly the friction a
  single static binary is meant to avoid.
- **`regexp`** (stdlib, RE2 engine) for pattern rules. Note for porting the
  existing `rules.yaml` patterns: RE2 supports `$1`-style backreferences in
  *replacement* text (all current rules use replacement-only backreferences,
  e.g. `'$1=[SECRET_REDACTED]'`) but **not** backreferences or
  lookahead/lookbehind *inside* the pattern itself — none of the current
  rules need that, but double-check each rule when porting `rules.yaml`.
- **`gopkg.in/yaml.v3`** for `rules.yaml`/`rules.local.yaml` parsing.

## Architecture (as built)

```
coding-agent-dlp-governance/
├── go.mod
├── rules.local.yaml.example  template a user copies to rules.local.yaml (gitignored)
├── README.md
├── cmd/
│   └── guardctl/
│       └── main.go           CLI entrypoint — stdlib only, no flag package even;
│                             hand-rolled arg parsing (resolves the "open question" below)
├── internal/
│   ├── engine/
│   │   ├── rules.go           rule struct + compile/validate (name, pattern, type: pattern|entropy, action, scope, enforced)
│   │   ├── scan.go            walks arbitrary JSON/strings applying rules — the hook payload's prompt/tool_input/tool_output shape
│   │   ├── mask.go            turns a raw match into a safe-to-store preview (e.g. `AKIA************`) — raw secret never persisted
│   │   ├── rules.yaml         team-managed default rules — moved here (not repo root) so go:embed can bundle it
│   │   └── default_rules.go   //go:embed rules.yaml — bakes the default ruleset into the binary at build time
│   ├── adapters/
│   │   ├── claudecode/        UserPromptSubmit / PreToolUse / PostToolUse — fully implemented
│   │   ├── copilot/           stub — same interface, Copilot's onPreToolUse payload shape
│   │   ├── cursor/            stub — beforeSubmitPrompt / tool hooks
│   │   └── codex/             stub — hooks.json, shell-tool only by that tool's own design
│   ├── store/
│   │   ├── schema.sql          findings + rules + rule_audit + rule_groups + rule_group_members — moved here (not repo root) for go:embed
│   │   ├── store.go            //go:embed schema.sql + CRUD for findings/rules/rule_audit, WAL mode, FK enforcement on
│   │   └── groups.go           rule-group CRUD, CompiledRulesForGroups (the group-aware filter), AddRuleToGroup (additive) vs SetRuleGroups (wholesale)
│   ├── auth/
│   │   └── auth.go            shared-password + session-cookie auth for the dashboard, same model as the proxy project
│   ├── dashboard/
│   │   ├── api.go             findings/rules/rule-audit/groups JSON endpoints
│   │   ├── server.go          http.Server wiring, embeds static/ via embed.FS
│   │   └── static/            hand-built dashboard UI (index.html + app.js, no framework) — see "Dashboard design" below
│   └── install/
│       └── install.go         guardctl init — writes hook config into the target tool's settings file;
│                             ClaudeCodeGroups lets each hook event get its own --group flag
├── data/                      runtime sqlite (gitignored)
├── logs/                      runtime logs (gitignored)
└── (Go tests live alongside code as *_test.go, per Go convention)
```

Note vs. the original plan: `rules.yaml` and `schema.sql` moved from the
repo root into `internal/engine/` and `internal/store/` respectively —
`go:embed` paths can't contain `..`, so each embedded file has to live
inside (or under) the package that embeds it.

### CLI surface (as built)

- `guardctl hook claude-code <prompt-submit|pre-tool-use|post-tool-use> [--group=name1,name2]` —
  invoked BY Claude Code per the hook config `guardctl init` writes; reads
  the event's JSON from stdin, calls the engine, exits 0 (allow), writes a
  warning (stdout/stderr per that event's contract), or exits 2 (block) on a
  high-confidence match. Confirmed against `code.claude.com/docs/en/hooks`:
  `PreToolUse` rewrites via `hookSpecificOutput.updatedInput`, `PostToolUse`
  via `hookSpecificOutput.updatedToolOutput`, `UserPromptSubmit` cannot
  rewrite at all (only `additionalContext`) — see "Rule groups" and the
  README's hook-contract section for the full breakdown. `--group` scopes
  the invocation to a strict allowlist of named rule groups; omitted, every
  enabled rule runs (unchanged from the original design).
- `guardctl init [--tool claude-code] [--scope project|user] [--prompt-group NAME] [--pre-tool-group NAME] [--post-tool-group NAME]` —
  writes hook entries into `.claude/settings.json` (project) or
  `~/.claude/settings.json` (user), pointing at the installed `guardctl`
  binary. The `--*-group` flags (added after the initial build, see "Rule
  groups" below) let each hook event be scoped to a different group.
- `guardctl serve [--port 4127] [--password ...]` — starts the dashboard;
  refuses to start without a configured password (`GUARDCTL_DASHBOARD_PASSWORD`
  or `--password`), same posture as the proxy project.

Dropped from the original plan: a standalone `guardctl rules test` CLI
subcommand — the dashboard's `POST /api/rules/test` sandbox covers this
need and a CLI-only duplicate wasn't built.

### Storage policy

`findings` never stores a raw matched value or its surrounding raw text —
only: tool, hook event, decision (`block`/`warn`/`allow`), rule name, a
**masked** preview (`mask.go`), and a timestamp. This holds even for `warn`
outcomes, which (unlike `block`+redact) don't rewrite the original text —
so the log itself must not become a place secrets end up at rest.

### Rule tiering

- `rules.yaml` seeds the `rules` table once with `scope='team'` on first run
  (DB is authoritative after that, same "seed once" pattern as the proxy
  project).
- Rules with `enforced: true` (named high-confidence secret patterns) can be
  downgraded in severity locally but not disabled outright through the
  dashboard/CLI — a UI-level guardrail, not a technical one; documented as a
  known limitation (a user can always edit the SQLite file directly).
- Everything else (entropy, PII, non-enforced team rules) is freely
  disable-able, with the dashboard defaulting to suggesting "allowlist this
  specific match" over "disable the whole rule."

## Rule groups (added after the initial build)

Not in the original plan — added when the team wanted different rule sets
per hook event (e.g. stricter rules on `PreToolUse` than on prompt-submit).
Two design decisions were made explicitly before building this:

1. **Group scope is per hook event, not per install.** `guardctl init`
   takes `--prompt-group`, `--pre-tool-group`, `--post-tool-group`
   independently, each optional.
2. **Groups are a strict allowlist, not additive.** A hook invoked with
   `--group=strict` runs *only* rules in "strict" — an ungrouped rule is
   inert for that hook. Omitting `--group` keeps the original behavior:
   every enabled rule, ungrouped. This means a rule with no group
   assignment is invisible to any group-scoped hook, by design.

Schema: `rule_groups` (id, name, description) + `rule_group_members`
(rule_id, group_id) join table, `ON DELETE CASCADE` — which required
turning on `PRAGMA foreign_keys = ON` (SQLite ignores FK constraints
without it per-connection; this had been off since the original build).

Two membership-mutation primitives, not one, because the two dashboard
creation flows have different correctness requirements:
- `SetRuleGroups` (wholesale replace) — used by the per-rule toggle chips
  and by "create a new rule → assign it to groups" (safe: a new rule has no
  prior membership to lose).
- `AddRuleToGroup` (additive, single membership) — used by "create a new
  group → pick existing rules for it" (must not clobber those rules'
  membership in any *other* group, which a wholesale replace would).

`CompiledRulesForGroups(names []string)` is the group-aware counterpart to
`AllCompiledRules()`: empty/nil input returns every enabled rule (backward
compatible); one or more names returns only enabled rules belonging to at
least one of them.

Dashboard: a Groups bar on the Rules tab (create/delete, chips), a
toggle-chip row per rule card, a "+ New group" panel with a rule checklist,
and a group checklist in the test sandbox's "Save as local rule" flow.

## Dashboard design

This is a tool the team will actually look at, so it should look considered,
not like a default admin-scaffold page. Concrete direction, not "make it
nice":

- **No framework, no CDN dependency** — the CSP-free equivalent problem
  still applies: don't reach for a font/icon CDN, since this is served from
  a local Go binary with no internet dependency by design. Inline a real
  font (system stack is fine — e.g. a serif/sans pairing from what's already
  installed, no webfont fetch) and hand-roll the handful of icons needed
  (severity dot, chevron) as inline SVG, not an icon-font package.
  Rather than sourcing this via the artifact CSP conventions, apply the same
  discipline directly.
- **Avoid the generic-AI-dashboard look**: no purple-to-blue gradient hero,
  no generic Inter-everywhere with `rounded-lg` cards and an accent rail,
  no emoji as section markers. Pick one deliberate accent color tied to the
  severity semantics already in the data (e.g. a warm amber/red for
  block/warn, not decoration), and a neutral ground that isn't pure grey.
- **Information density over decoration** — this is scanned, not read: the
  Findings view is a table (tool, event, rule, decision as a colored pill,
  timestamp), sortable/filterable, with masked preview visible inline (never
  a click-to-reveal secret, since nothing sensitive is stored to reveal).
  Rules view: team rules visibly distinct (e.g. a lock glyph + "managed"
  label) from local rules (fully editable inline), with the test-sandbox as
  a persistent panel, not a modal.
- Both light and dark mode, since this will be opened at all hours next to
  a terminal — respect `prefers-color-scheme`, no light-only page.

## Build sequence

1. **Engine** (`internal/engine`) — rule struct, compile/validate, scan
   (string + recursive JSON walk), entropy check, mask. Table-driven Go
   tests ported conceptually from the proxy project's `test/smoke.mjs`
   fixtures (email, AWS key, generic secret assignment) plus new entropy
   cases.
2. **Storage** (`internal/store`) — `schema.sql` + CRUD, WAL mode, same
   findings/rules/rule_audit shape as above.
3. **Claude Code adapter + `guardctl init`** — first working adapter
   (richest hook surface). Copilot/Cursor/Codex land as stubs implementing
   the same adapter interface so the engine/CLI contract is proven
   multi-tool-shaped without blocking ship on all four.
4. **Dashboard** — API + embedded static UI per "Dashboard design" above:
   Findings feed, Rules editor (team read-only + local editable + test
   sandbox), Rule audit log.
5. **Docs** — `README.md` following this workspace's established style
   (purpose, setup, known limitations), cross-referencing the proxy project
   and clarifying when to use which.

## Resolved: CLI parsing

Went with neither stdlib `flag` nor `cobra` — `main.go` hand-parses
`os.Args` with a simple loop matching `--flag value` pairs per subcommand.
Simplest option that avoids a dependency, and the flag surface per
subcommand is small enough (2-5 flags) that `flag`'s marginal ergonomics
weren't worth introducing a second parsing convention alongside the
subcommand dispatch `main()` already needed.

## Bugs caught during verification (worth knowing before touching this code)

- **`findings.decision` CHECK constraint didn't include `'redact'`** — only
  `'allow'|'warn'|'block'`. Every redact-outcome finding was silently
  failing to insert (the error was being discarded by the adapter's
  `recordAll` helper). Fixed the constraint, stopped swallowing the error
  (now logged to stderr), and added a regression test
  (`TestRecordFinding_AcceptsEveryDecisionTheEngineCanProduce`) that inserts
  every `engine.Action` value and confirms none are rejected.
- **`var out []T` in every `store.List*` function returns `nil` when there
  are no rows**, which `encoding/json` serializes as `null`, not `[]`. Broke
  the dashboard's `groupsCache.length` check on first load with zero
  groups. Fixed `ListGroups`, `ListFindings`, `ListRules`, and
  `ListRuleAudit` to initialize `out := []T{}` instead. Worth remembering
  for any new `List*` function added later.
- **CSS specificity fight**: `.new-group-panel input` / `.sandbox input`
  both set `width: 100%`, which also stretched the `<input type="checkbox">`
  elements in the rule/group checklists to full row width. Fixed by
  excluding `[type="checkbox"]` from those selectors rather than reordering
  rules — see the CSS "watch your selector specificities" guidance this
  project follows.

## Verification

- `go test ./...` covers engine rule matching (incl. entropy), `mask.go`
  never leaking a raw secret into its output, store read/write including
  group CRUD and the strict-allowlist filter, the hook exit-code/stdout
  contract per Claude Code hook event, the installer's per-event `--group`
  flag merging, and the dashboard API's auth gate, rule CRUD, and group
  endpoints (create/assign/filter/delete) exercised through a real
  `httptest.Server`, not just unit-level store calls.
- End-to-end, done live rather than just planned: `guardctl init` in this
  workspace's own `.claude/settings.json`, real Claude Code hook payloads
  piped into the compiled binary (prompt block, `PreToolUse` redact via
  `updatedInput`, `PostToolUse` redact via `updatedToolOutput`), confirmed
  in the dashboard with masked previews only; the Groups feature was
  verified the same way — created a group and toggled membership through
  an actual browser (Playwright), confirmed in SQLite, then confirmed
  `--group=strict` at the CLI level only lets allowlisted rules fire while
  the ungrouped default still catches everything.
