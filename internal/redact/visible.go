package redact

import (
	"fmt"
	"strings"
	"unicode"
)

// Visible writes characters that a screen does not show, or that change the order of the
// others, as their number, such as [U+202E]. Somebody who has to decide about a text would
// otherwise see another one than a machine reads. Line ends and tabs stay, and so do
// invisible characters where a script or an emoji needs them.
func Visible(s string) string {
	runes := []rune(s)
	var out strings.Builder
	for i, r := range runes {
		before, after := rune(0), rune(0)
		if i > 0 {
			before = runes[i-1]
		}
		if i+1 < len(runes) {
			after = runes[i+1]
		}
		if hidden(before, r, after) {
			fmt.Fprintf(&out, "[U+%04X]", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

func hidden(before, r, after rune) bool {
	const joiner, nonJoiner = '\u200d', '\u200c'
	switch {
	case r == '\n' || r == '\t' || r >= ' ' && r <= '~':
		return false
	case r == '\r':
		return after != '\n'
	case r == joiner || r == nonJoiner: // between letters of some scripts, and in an emoji
		return before <= unicode.MaxLatin1 || after <= unicode.MaxLatin1
	case unicode.Is(unicode.Variation_Selector, r): // it belongs to the character before it
		return before <= unicode.MaxASCII && !strings.ContainsRune("0123456789#*", before) || unicode.Is(unicode.Variation_Selector, before)
	case unicode.Is(unicode.Prepended_Concatenation_Mark, r): // Arabic signs that one can see
		return false
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Other_Default_Ignorable_Code_Point)
}
