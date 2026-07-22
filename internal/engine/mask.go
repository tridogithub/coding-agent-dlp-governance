package engine

import "strings"

// Mask turns a raw matched value into a safe-to-store/display preview. A
// findings row must never contain the raw secret, even for warn-only
// outcomes where the original text is otherwise left untouched — see the
// storage policy in the implementation plan.
func Mask(raw string) string {
	const (
		prefixLen  = 4
		maskChars  = 12
		shortLimit = 6
	)
	if len(raw) <= shortLimit {
		return strings.Repeat("*", len(raw))
	}
	prefix := raw[:prefixLen]
	return prefix + strings.Repeat("*", maskChars)
}
