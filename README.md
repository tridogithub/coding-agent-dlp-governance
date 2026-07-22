# guardctl

A local DLP guardrail for coding agents. It hooks into an agent's own hook
mechanism — a local config file that runs a command on prompt-submit /
tool-use events — to catch secrets and PII **before** they reach the model,
or before they leave the model in a tool result, without needing a network
proxy or every teammate to run a separate process.

A single static Go binary: no runtime to install, no dependencies for
teammates to keep in sync. Download it, run `guardctl init`, done.

## How this differs from `claude-code-DLP-proxy-server`

The sibling project in this workspace solves the same underlying problem
(pasted secrets, agents reading `.env` files) via a network reverse proxy in
front of Claude Code's API traffic. That's a stronger technical boundary,
but it only works for Claude Code, and needs a process running per machine
plus `ANTHROPIC_BASE_URL` set in every shell.

`guardctl` takes the complementary approach: each agent's **hook**
mechanism instead of the network layer. Weaker enforcement guarantee (most
hook APIs can only allow/block, not silently rewrite — see "Known
limitations" below), but works across more tools and needs nothing running
in the background. Use both if you want defense in depth for Claude Code
specifically; use `guardctl` alone if you need coverage across Copilot,
Cursor, or Codex too (as those adapters land — see "Status").

## Status

| Agent | Support |
|---|---|
| Claude Code | ✅ Implemented — `UserPromptSubmit`, `PreToolUse`, `PostToolUse` |
| GitHub Copilot | 🚧 Stubbed, not implemented |
| Cursor | 🚧 Stubbed, not implemented |
| Codex CLI | 🚧 Stubbed, not implemented |

## Setup

```bash
go build -o guardctl ./cmd/guardctl
./guardctl init --scope project   # or --scope user for ~/.claude/settings.json
```

This writes `guardctl hook claude-code <event>` entries into
`.claude/settings.json` (merging with whatever's already there — see
`internal/install`) and seeds the local SQLite database with the default
ruleset. From then on, guardctl runs automatically whenever Claude Code
submits a prompt or calls a tool in that project.

To review findings and manage rules:

```bash
export GUARDCTL_DASHBOARD_PASSWORD=choose-something-only-your-team-knows
./guardctl serve --port 4127
# visit http://127.0.0.1:4127
```

The dashboard refuses to start without a password — same reasoning as the
proxy project's dashboard: once it can show findings and edit rules,
localhost-only binding alone isn't a sufficient boundary.

## What it catches, by default

`internal/engine/rules.yaml` (embedded into the binary at build time) ships
with:

- **Named secret patterns** (AWS access keys, GitHub tokens, PEM private
  key blocks, generic `key=value`/`token=value` assignments) — high
  confidence, `enforced: true`, default action `block` (or `redact` for the
  generic assignment pattern).
- **Email addresses** (PII) — `warn` by default.
- **High-entropy tokens** — a Shannon-entropy check over whitespace-split
  tokens, catching secret-shaped strings with no dedicated pattern.
  Noisier by nature, `warn` by default.

These seed the `rules` table once, on first run — after that, the database
is authoritative, and the dashboard (or its API) is how you edit rules
going forward. Rules marked `enforced: true` can be downgraded in severity
(e.g. `block` → `warn`) through the dashboard, but not disabled or deleted
outright — that's a UI-level guardrail, not a technical one; a determined
user can still edit the SQLite file directly (see "Known limitations").

## Rule groups: different rules for different hooks

By default every enabled rule runs on every hook — but a rule can be
assigned to one or more named **groups** in the dashboard's Rules tab, and
a hook can be scoped to run only the rules in a given group:

```bash
guardctl init --pre-tool-group=strict --post-tool-group=strict
# UserPromptSubmit left ungrouped -> still runs every enabled rule
```

This writes `--group=strict` onto the `pre-tool-use`/`post-tool-use`
hook commands guardctl init generates. Groups are a **strict allowlist**,
not additive: a hook invoked with `--group=strict` runs *only* rules
assigned to "strict" — an ungrouped rule is inert for that hook unless you
also put it in the group. Omitting `--group` entirely (the default) keeps
today's behavior: every enabled rule, ungrouped.

Manage groups from the dashboard's Rules tab. The relationship is many-to-many
(a rule can be in several groups, a group holds several rules), and both
creation directions are wired up:

- **New group → pick existing rules**: "+ New group" opens a panel with a
  name/description and a checklist of every current rule. Selected rules are
  added to the group via `PUT /api/rules/{id}/groups/{groupId}` — an
  *additive* single-membership call (`store.AddRuleToGroup`) that only adds
  that one membership, so it can't wipe out a rule's membership in some
  other group it's already in.
- **New rule → assign to groups**: the test sandbox's "Save as local rule"
  has a group checklist too; after the rule is created, selected groups are
  set via `PUT /api/rules/{id}/groups` (`store.SetRuleGroups`, a wholesale
  replace) — safe here since a brand-new rule has no prior membership to lose.
- **Per-rule toggle chips** in the Rules list use the same wholesale
  `SetRuleGroups` call, since the client already knows the rule's full
  current membership before toggling one chip.

Under the hood: `internal/store/groups.go` (`CompiledRulesForGroups`,
`SetRuleGroups`, `AddRuleToGroup`), and the API at `GET/POST /api/groups`,
`DELETE /api/groups/{id}`, `PUT /api/rules/{id}/groups`,
`PUT /api/rules/{id}/groups/{groupId}`.

## Architecture

```
internal/engine/     rule model, scan logic (pattern + entropy), masking
internal/store/       SQLite (pure-Go, no cgo) — findings, rules, rule_audit,
                      rule_groups/rule_group_members (groups.go)
internal/adapters/    one package per agent, translating that agent's hook
                      JSON contract into engine.Scan() calls
internal/auth/        dashboard's shared-password session auth
internal/dashboard/   JSON API + the embedded static UI (embed.FS)
internal/install/     writes/merges hook config into an agent's settings file
                      (ClaudeCodeGroups: per-hook-event --group flags)
cmd/guardctl/         CLI entrypoint (hook/init/serve subcommands, --group
                      parsing, --*-group init flags)
```

### The Claude Code hook contract, and what it means for redaction

Confirmed against `code.claude.com/docs/en/hooks` — capabilities differ per
event, which is why the three handlers in
`internal/adapters/claudecode/claudecode.go` behave differently:

- **`UserPromptSubmit`** cannot modify the prompt text at all, only add
  `additionalContext` alongside it. A rule that matches here can only warn
  — the original prompt (secret and all) still reaches the model. Use
  `block` for anything you actually need stopped at this stage.
- **`PreToolUse`** can rewrite the tool's arguments via
  `hookSpecificOutput.updatedInput` before the tool runs — e.g. stripping a
  secret out of a `Bash` command before it executes.
- **`PostToolUse`** can rewrite the tool's result via
  `hookSpecificOutput.updatedToolOutput` — e.g. stripping a secret out of a
  file Claude just read, before it enters the model's context.

All three block the same way: exit code 2, reason on stderr.

### Storage policy

A finding never stores the raw matched value — only a masked preview
(`internal/engine/mask.go`, e.g. `AKIA************`). This matters more
here than it did for the proxy project: a `warn` outcome does *not* rewrite
the original text, so the findings log itself must never become a place
secrets end up at rest.

## Testing

```bash
go test ./...
```

Table-driven tests per package: rule compilation/matching (including
entropy and the block/warn/redact split), the SQLite store (seeding,
enforced-rule protections, decision persistence, group CRUD and the
strict-allowlist filter, additive vs. wholesale membership semantics), the
Claude Code adapter's exit-code/JSON contract per event, the hook-config
installer's merge/idempotency behavior including per-event `--group` flags,
and the dashboard API's auth gate, rule CRUD, and group endpoints.

## Known limitations

- **Hooks are locally configurable, not a security boundary.** A developer
  can edit `.claude/settings.json` and remove the hook entirely. This
  guards against careless mistakes — pasted keys, careless file reads —
  not a motivated insider. Pair it with server-side secret scanning or
  network DLP if that's part of your threat model.
- **`UserPromptSubmit` cannot rewrite the prompt.** A `redact` rule that
  only fires at this stage is downgraded to a warning in practice; the
  secret still reaches the model. Rely on `block` for prompt-stage secrets
  you actually need stopped.
- **Regex + entropy only, no NER/ML-based PII detection.** Good for known
  formats; won't catch novel or unstructured PII on its own.
- **Copilot, Cursor, and Codex adapters are not implemented yet** — see
  "Status" above. Codex's own hooks are experimental, off by default, and
  only intercept its shell tool by that tool's own design, so it will
  always have narrower coverage than Claude Code even once built.
- **Per-machine.** Each developer runs their own instance against their own
  `guardctl init`; there's no shared, centrally-hosted dashboard.
