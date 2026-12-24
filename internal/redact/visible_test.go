package redact

import "testing"

func TestVisible(t *testing.T) {
	for in, want := range map[string]string{
		"UPDATE t SET a = 1;\r\n\t-- 退款 ¥680, café, ×": "UPDATE t SET a = 1;\r\n\t-- 退款 ¥680, café, ×",
		"/* \u202e } \u2066if\u2069 */":                "/* [U+202E] } [U+2066]if[U+2069] */",
		"ad\u200bmin \u200d ad\u200dmin":               "ad[U+200B]min [U+200D] ad[U+200D]min",
		"-- a\rDROP\x00\x1b[2K\x7f\u0085":              "-- a[U+000D]DROP[U+0000][U+001B][2K[U+007F][U+0085]",
		"a\u2028b\u2029c\ufeff\u00ad\u3164\U000e0041":  "a[U+2028]b[U+2029]c[U+FEFF][U+00AD][U+3164][U+E0041]",
		"👨\u200d👩\u200d👧 ❤\ufe0f 1\ufe0f\u20e3":        "👨\u200d👩\u200d👧 ❤\ufe0f 1\ufe0f\u20e3", // emoji
		"می\u200cخواهم \u0600":                         "می\u200cخواهم \u0600",                  // Persian
		"a\ufe01 語\U000e0101\U000e0102":                "a[U+FE01] 語\U000e0101[U+E0102]",        // a text hidden in selectors
		"":                                             "",
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%+q) = %+q, want %+q", in, got, want)
		}
	}
}
