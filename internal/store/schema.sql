-- guardctl — SQLite schema. Applied idempotently at startup.
--
-- Deliberately different from the sibling claude-code-DLP-proxy-server's
-- schema: that project stores the post-redaction request body because by
-- the time it records a row, secrets are already stripped out. Here, a
-- "warn" outcome does NOT rewrite the original text, so findings must never
-- store the raw matched value or surrounding raw text — only a masked
-- preview (see internal/engine/mask.go).

CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  tool TEXT NOT NULL,             -- e.g. 'claude-code', 'copilot', 'cursor', 'codex'
  hook_event TEXT NOT NULL,       -- e.g. 'prompt-submit', 'pre-tool-use', 'post-tool-use'
  tool_name TEXT,                 -- the agent's own tool name, e.g. 'Read', 'Bash' (null for prompt events)
  decision TEXT NOT NULL CHECK (decision IN ('allow', 'warn', 'redact', 'block')),
  rule_name TEXT NOT NULL,
  match_count INTEGER NOT NULL DEFAULT 1,
  masked_preview TEXT NOT NULL    -- e.g. "AKIA************" — never the raw value
);

CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT,
  type TEXT NOT NULL DEFAULT 'pattern' CHECK (type IN ('pattern', 'entropy')),
  pattern TEXT,
  flags TEXT,
  action TEXT NOT NULL CHECK (action IN ('block', 'warn', 'redact')),
  replacement TEXT,
  min_entropy REAL,
  min_length INTEGER,
  enabled INTEGER NOT NULL DEFAULT 1,
  enforced INTEGER NOT NULL DEFAULT 0,
  scope TEXT NOT NULL DEFAULT 'team' CHECK (scope IN ('team', 'local')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (name)
);

-- Rule groups: a rule may belong to any number of groups. A hook invocation
-- can be scoped to one or more groups (`guardctl hook claude-code <event>
-- --group=name1,name2`) so different hook events can run different subsets
-- of rules — e.g. a stricter group on PreToolUse than on prompt-submit.
-- Groups are a strict allowlist when specified: only rules in the named
-- group(s) run, not "those plus every ungrouped rule". Omitting --group
-- entirely keeps today's behavior — every enabled rule runs, ungrouped.
CREATE TABLE IF NOT EXISTS rule_groups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rule_group_members (
  rule_id INTEGER NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
  group_id INTEGER NOT NULL REFERENCES rule_groups(id) ON DELETE CASCADE,
  PRIMARY KEY (rule_id, group_id)
);

-- No "actor" column: dashboard auth is a single shared local password, not
-- per-user accounts — same reasoning as the sibling proxy project.
CREATE TABLE IF NOT EXISTS rule_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id INTEGER,
  change_type TEXT NOT NULL CHECK (change_type IN ('create', 'update', 'delete', 'enable', 'disable')),
  before_json TEXT,
  after_json TEXT,
  ts TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_ts ON findings (ts);
CREATE INDEX IF NOT EXISTS idx_findings_tool ON findings (tool);
CREATE INDEX IF NOT EXISTS idx_findings_decision ON findings (decision);
