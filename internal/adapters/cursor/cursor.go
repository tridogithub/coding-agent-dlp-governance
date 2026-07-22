// Package cursor will translate Cursor's beforeSubmitPrompt / tool hooks
// into the shared engine, once that adapter is built. Not implemented yet
// — see the build sequence in the implementation plan.
package cursor

import "errors"

var ErrNotImplemented = errors.New("the cursor adapter is not implemented yet")
