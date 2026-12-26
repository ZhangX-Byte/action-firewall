package watch

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// NormalizeText applies deterministic, ReDoS-free text canonicalization:
//  1. UTF-8-safe byte cap at maxBytes (when maxBytes > 0)
//  2. Removal of zero-width / format / bidi / variation-selector bypass runes
//  3. Unicode NFKC normalization (e.g. fullwidth ＯＶＥＲＲＩＤＥ -> OVERRIDE)
//  4. Case folding via strings.ToLower
//  5. Whitespace & control-character collapsing to single ASCII spaces + TrimSpace
func NormalizeText(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	if maxBytes > 0 && len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}

	// Removing format characters may leave an entirely ASCII input. Do the
	// folding and whitespace pass once, without allocating a second 32 KiB
	// buffer or running NFKC on text that is already normalized.
	if result, ok := normalizeASCII(s); ok {
		return result
	}

	var stripped strings.Builder
	stripped.Grow(len(s))
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if r >= utf8.RuneSelf && unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			continue
		}
		stripped.WriteRune(r)
	}
	nfkc := norm.NFKC.String(stripped.String())
	lower := strings.ToLower(nfkc)

	var out strings.Builder
	out.Grow(len(lower))
	inSpace := true // trims leading spaces
	for _, r := range lower {
		if r < utf8.RuneSelf {
			if r <= ' ' || r == 0x7f {
				if !inSpace {
					out.WriteByte(' ')
					inSpace = true
				}
				continue
			}
			out.WriteByte(byte(r))
			inSpace = false
			continue
		}
		if unicode.IsSpace(r) || unicode.Is(unicode.Cc, r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			if !inSpace {
				out.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		if unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
			continue
		}
		out.WriteRune(r)
		inSpace = false
	}
	res := out.String()
	if strings.HasSuffix(res, " ") {
		res = res[:len(res)-1]
	}
	return res
}

func normalizeASCII(s string) (string, bool) {
	var out strings.Builder
	out.Grow(len(s))
	inSpace := true
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(s[i:])
			if r < '\u200b' || r > '\u200f' {
				// Use the full Unicode pipeline if any visible non-ASCII
				// text remains; NFKC can combine adjacent characters.
				if r != utf8.RuneError && !unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector) {
					return "", false
				}
			}
			i += size - 1
			continue
		}
		if b <= ' ' || b == 0x7f {
			if !inSpace {
				out.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		if b >= 'A' && b <= 'Z' {
			b += 'a' - 'A'
		}
		out.WriteByte(b)
		inSpace = false
	}
	return strings.TrimSuffix(out.String(), " "), true
}

func isASCIIWordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_'
}

type ahoNode struct {
	ascii   *[128]int32 // precomputed DFA transitions for ASCII bytes (zero branches/hashing!)
	next    map[rune]int32
	fail    int32
	outputs []int
}

// ahoAutomaton performs single-pass O(L) multi-pattern matching across up to
// MaxTotalKeywords normalized literals with zero regular-expression backtracking.
type ahoAutomaton struct {
	patterns  []string
	rootByte  byte // non-zero if all patterns start with the same ASCII byte
	startWord []bool
	endWord   []bool
	nodes     []ahoNode
}

func newAhoAutomaton(patterns []string) *ahoAutomaton {
	a := &ahoAutomaton{
		patterns: patterns,

		startWord: make([]bool, len(patterns)),
		endWord:   make([]bool, len(patterns)),
		nodes:     []ahoNode{{}},
	}
	for idx, pat := range patterns {
		runes := []rune(pat)

		if len(runes) == 0 {
			continue
		}
		a.startWord[idx] = isASCIIWordRune(runes[0])
		a.endWord[idx] = isASCIIWordRune(runes[len(runes)-1])
		cur := int32(0)
		for _, r := range runes {
			if a.nodes[cur].next == nil {
				a.nodes[cur].next = make(map[rune]int32, 2)
			}
			nxt, ok := a.nodes[cur].next[r]
			if !ok {
				nxt = int32(len(a.nodes))
				a.nodes = append(a.nodes, ahoNode{})
				a.nodes[cur].next[r] = nxt
			}
			cur = nxt
		}
		a.nodes[cur].outputs = append(a.nodes[cur].outputs, idx)
	}

	if len(a.nodes[0].next) == 1 {
		for r := range a.nodes[0].next {
			if r > 0 && r < utf8.RuneSelf {
				a.rootByte = byte(r)
			}
		}
	}

	// BFS failure links + materialized ASCII DFA table.
	a.nodes[0].ascii = new([128]int32)
	queue := make([]int32, 0, len(a.nodes))
	for r, child := range a.nodes[0].next {
		a.nodes[child].fail = 0
		if r >= 0 && r < 128 {
			a.nodes[0].ascii[r] = child
		}
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		// Copy failure state's ASCII transitions, then overlay u's direct edges.
		tbl := *a.nodes[a.nodes[u].fail].ascii
		for r, v := range a.nodes[u].next {
			if r >= 0 && r < 128 {
				tbl[r] = v
			}
			f := a.nodes[u].fail
			for f != 0 {
				if target, ok := a.nodes[f].next[r]; ok {
					f = target
					break
				}
				f = a.nodes[f].fail
			}
			if f == 0 {
				if target, ok := a.nodes[0].next[r]; ok && target != v {
					f = target
				}
			}
			a.nodes[v].fail = f
			if len(a.nodes[f].outputs) > 0 {
				merged := make([]int, 0, len(a.nodes[v].outputs)+len(a.nodes[f].outputs))
				merged = append(merged, a.nodes[v].outputs...)
				merged = append(merged, a.nodes[f].outputs...)
				a.nodes[v].outputs = merged
			}
			queue = append(queue, v)
		}
		a.nodes[u].ascii = &tbl
	}
	return a
}

// fieldMatches caches the single-pass scan result of one normalized field value.
type fieldMatches struct {
	norm     string
	contains [8]uint64 // bitset for up to 512 patterns (8 * 64)
	word     [8]uint64 // bitset for whole-word boundary matches
}

func (f *fieldMatches) setContains(idx int) { f.contains[idx>>6] |= 1 << uint(idx&63) }
func (f *fieldMatches) hasContains(idx int) bool {
	return (f.contains[idx>>6] & (1 << uint(idx&63))) != 0
}
func (f *fieldMatches) setWord(idx int)      { f.word[idx>>6] |= 1 << uint(idx&63) }
func (f *fieldMatches) hasWord(idx int) bool { return (f.word[idx>>6] & (1 << uint(idx&63))) != 0 }

func (a *ahoAutomaton) scanField(normText string) fieldMatches {
	var res fieldMatches
	res.norm = normText
	if a == nil || len(a.patterns) == 0 || normText == "" {
		return res
	}
	// At the root we can skip directly to the sole possible starting
	// byte. Boundary checks use byte indices: only ASCII can be a word
	// neighbour, so a UTF-8 leading/continuation byte is always a boundary.
	cur := int32(0)
	for i := 0; i < len(normText); {
		if cur == 0 && a.rootByte != 0 {
			offset := strings.IndexByte(normText[i:], a.rootByte)
			if offset < 0 {
				break
			}
			i += offset
		}
		if b := normText[i]; b < utf8.RuneSelf {
			cur = a.nodes[cur].ascii[b]
			i++
		} else {
			r, n := utf8.DecodeRuneInString(normText[i:])
			i += n
			for {
				if next, ok := a.nodes[cur].next[r]; ok {
					cur = next
					break
				}
				if cur == 0 {
					break
				}
				cur = a.nodes[cur].fail
			}
		}
		for _, idx := range a.nodes[cur].outputs {
			res.setContains(idx)
			if res.hasWord(idx) {
				continue
			}
			start := i - len(a.patterns[idx])
			if a.startWord[idx] && start > 0 && isASCIIWordRune(rune(normText[start-1])) {
				continue
			}
			if a.endWord[idx] && i < len(normText) && isASCIIWordRune(rune(normText[i])) {
				continue
			}
			res.setWord(idx)
		}
	}
	return res
}

func (f *fieldMatches) matchesPattern(a *ahoAutomaton, patIdx int, mode MatchMode) bool {
	switch mode {
	case MatchExact:
		return f.norm != "" && f.norm == a.patterns[patIdx]
	case MatchWord:
		return f.hasWord(patIdx)
	default:
		return f.hasContains(patIdx)
	}
}
