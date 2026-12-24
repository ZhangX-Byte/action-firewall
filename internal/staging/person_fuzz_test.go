package staging

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
)

// FuzzSamePrincipal spells names in other ways. Whoever could make one of them another person
// could approve the own action.
func FuzzSamePrincipal(f *testing.F) {
	for _, seed := range [][3]string{{"alice", "ALICE", "bob"}, {"Jos\u00e9", "jose\u0301", "JOSE\u0301"}, {"\uff21lice", "ali\u200bce", "alice"}, {"stra\u00dfe", "STRASSE", "stra\u1e9ee"},
		{"\u0130", "i\u0307", "I\u0307"}, {"\u03c2", "\u03c3", "\u03a3"}, {"\u212a", "k", "K"}, {"a\xff", "a", "\xff"}, {"\u0345", "\u03b9", "\u0399"}, {"\ufb01", "fi", "FI"}, {" x\u3000", "x", "\u2002x"}} {
		f.Add(seed[0], seed[1], seed[2])
	}
	f.Fuzz(func(t *testing.T, a, b, c string) {
		if SamePrincipal(a, b) != SamePrincipal(b, a) {
			t.Fatalf("%q and %q are one person only in one order", a, b)
		}
		if SamePrincipal(a, b) && SamePrincipal(b, c) && !SamePrincipal(a, c) {
			t.Fatalf("%q is %q and that is %q, but the first is not the last", a, b, c)
		}
		// A name that somebody can read is never nobody's.
		if strings.ContainsFunc(a, func(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }) && !SamePrincipal(a, a) {
			t.Fatalf("%q is not the same as itself", a)
		}
		if !SamePrincipal(a, a) || !utf8.ValidString(a) {
			return
		}
		// The capital of the dotless i is that of i, but the two are different letters.
		nfd := norm.NFD.String(a)
		if !strings.ContainsRune(a, '\u0131') && !SamePrincipal(a, cases.Upper(language.Und).String(nfd)) {
			t.Errorf("%q in capitals is another person", a)
		}
		for name, other := range map[string]string{"NFC": norm.NFC.String(a), "NFD": norm.NFD.String(a), "NFKC": norm.NFKC.String(a), "NFKD": norm.NFKD.String(a),
			"space": " \t" + a + "\u3000", "zero width": a + "\u200b", "byte order mark": "\ufeff" + a, "variation": a + "\ufe0f",
			"lower": cases.Lower(language.Und).String(nfd), "fold": cases.Fold().String(nfd)} {
			if !SamePrincipal(a, other) {
				t.Errorf("%s: %q is not %q", name, a, other)
			}
		}
	})
}
