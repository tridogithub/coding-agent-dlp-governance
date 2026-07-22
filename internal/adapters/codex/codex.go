// Package codex will translate OpenAI Codex CLI's hooks.json PreToolUse
// contract into the shared engine, once that adapter is built. Not
// implemented yet. Note for whoever builds this: Codex's hooks only
// intercept the shell (Bash) tool by that tool's own design, are
// experimental, and are disabled by default (opt-in via
// ~/.codex/config.toml's [features] codex_hooks = true) — so this adapter
// will always have narrower coverage than the Claude Code one, not a bug
// to fix here.
package codex

import "errors"

var ErrNotImplemented = errors.New("the codex adapter is not implemented yet")
