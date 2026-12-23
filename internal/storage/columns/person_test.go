package columns

import (
	"strings"
	"testing"
)

func TestValidPerson(t *testing.T) {
	for v, want := range map[string]bool{
		"boss": true, "Ana María": true, strings.Repeat("é", 128): true,
		"": false, strings.Repeat("a", 129): false, "a\nb": false, "a\xff": false,
	} {
		if got := ValidPerson(v); got != want {
			t.Errorf("ValidPerson(%q) = %v", v, got)
		}
	}
}
