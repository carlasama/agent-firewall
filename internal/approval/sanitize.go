package approval

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ForDisplay makes attacker-controlled text safe to show a human: control
// characters (including terminal escape sequences and bidi overrides that can
// reorder what is displayed) are replaced, and the result is truncated to max
// runes. It does not escape markup; callers must also use a plain-text
// channel.
func ForDisplay(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			b.WriteString("… [truncated]")
			break
		}
		switch {
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case unicode.IsControl(r), unicode.Is(unicode.Bidi_Control, r), r == utf8.RuneError:
			b.WriteRune('�')
		default:
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}
