// Package copilot will translate GitHub Copilot's onPreToolUse hook payload
// (.github/hooks/*.json) into the shared engine, once that adapter is
// built. Not implemented yet — see the build sequence in the implementation
// plan: Claude Code ships first since it has the richest hook surface,
// Copilot is next.
package copilot

import "errors"

// ErrNotImplemented is returned by guardctl's CLI dispatcher for this tool
// until the adapter lands, so `guardctl hook copilot ...` fails clearly
// instead of silently no-op'ing.
var ErrNotImplemented = errors.New("the copilot adapter is not implemented yet")
