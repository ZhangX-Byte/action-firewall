package keys

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

var (
	first  = []byte(strings.Repeat("a", 32))
	second = []byte(strings.Repeat("b", 32))
	third  = []byte(strings.Repeat("c", 40))
)

func ring(t *testing.T, current, previous []byte) *Ring {
	t.Helper()
	r, err := NewRing(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The ids are stored with slots and sent to receivers, so they must never change.
func TestKeyID(t *testing.T) {
	mac := hmac.New(sha256.New, first)
	mac.Write([]byte("action-firewall/key-id/v1"))
	want := hex.EncodeToString(mac.Sum(nil))[:16]
	if got := ID(first); got != want || got != "4c087ba8f3b92f1b" {
		t.Errorf("ID = %s, want %s", got, want)
	}
	if ID(first) == ID(second) {
		t.Error("two secrets have the same id")
	}
}

func TestNewRingRefusesBadSecrets(t *testing.T) {
	for name, tc := range map[string]struct {
		current, previous []byte
		want              error
	}{
		"no current":     {nil, nil, ErrTooShort},
		"short current":  {first[:31], nil, ErrTooShort},
		"short previous": {first, second[:31], ErrTooShort},
		"only previous":  {nil, first, ErrTooShort},
		"equal":          {first, bytes.Clone(first), ErrEqual},
	} {
		if r, err := NewRing(tc.current, tc.previous); r != nil || !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, %v, want %v", name, r, err, tc.want)
		} else if strings.Contains(err.Error(), "aaaa") {
			t.Errorf("%s: the error shows the secret", name)
		}
	}
}

func TestRing(t *testing.T) {
	current := bytes.Clone(first)
	alone := ring(t, current, nil)
	current[0] = 'x' // the ring has its own copy
	if _, ok := alone.Previous(); ok || alone.Current().ID() != ID(first) || !bytes.Equal(alone.Current().Secret(), first) || len(alone.Keys()) != 1 {
		t.Errorf("ring of one secret: %v", alone.Keys())
	}
	if ring(t, first, []byte{}).Keys()[0].ID() != ID(first) {
		t.Error("an empty previous secret is not the same as none")
	}

	r := ring(t, second, first)
	previous, ok := r.Previous()
	if !ok || previous.ID() != ID(first) || r.Current().ID() != ID(second) || len(r.Keys()) != 2 || r.Keys()[0].ID() != ID(second) {
		t.Errorf("ring of two secrets: %v", r.Keys())
	}
	for _, key := range r.Keys() {
		if got, ok := r.Find(key.ID()); !ok || !bytes.Equal(got.Secret(), key.Secret()) {
			t.Errorf("Find(%s) = %v, %v", key.ID(), got, ok)
		}
	}
	for _, id := range []string{"", ID(third)} {
		if got, ok := r.Find(id); ok || got.ID() != "" {
			t.Errorf("Find(%q) found %v", id, got)
		}
	}
}

func TestSignAndVerify(t *testing.T) {
	old, both, renewed := ring(t, first, nil), ring(t, second, first), ring(t, second, nil)
	data := []byte("data")
	id, sum := old.Sign(data)
	if id != ID(first) || !hmac.Equal(sum, old.Current().MAC(data)) {
		t.Errorf("Sign = %s, %x", id, sum)
	}
	if !both.Verify(id, data, sum) || !both.Verify("", data, sum) || renewed.Verify(id, data, sum) || renewed.Verify("", data, sum) {
		t.Error("only a ring with the secret may accept the signature")
	}
	if both.Verify(ID(second), data, sum) || both.Verify(ID(third), data, sum) || both.Verify(id, []byte("Data"), sum) || both.Verify(id, data, nil) {
		t.Error("another id, text or signature was accepted")
	}
	if id, _ := both.Sign(data); id != ID(second) {
		t.Errorf("signed with %s, want the current secret", id)
	}
}

func TestFor(t *testing.T) {
	both := ring(t, second, first)
	ids := func(candidates []Key) string {
		var out []string
		for _, k := range candidates {
			out = append(out, k.ID())
		}
		return strings.Join(out, " ")
	}
	all := ID(second) + " " + ID(first)
	for id, want := range map[string]string{"": all, ID(first): ID(first), ID(second): ID(second), ID(third): "", strings.ToUpper(ID(first)): "", ID(first) + " ": "", all: ""} {
		if got := ids(both.For(id)); got != want {
			t.Errorf("For(%q) = %q, want %q", id, got, want)
		}
	}
	for _, tc := range []struct {
		values []string
		want   string
	}{
		{nil, all}, {[]string{ID(first)}, ID(first)}, {[]string{ID(third)}, ""},
		{[]string{""}, ""}, {[]string{ID(first), ID(first)}, ""}, {[]string{ID(first), ID(second)}, ""}, {[]string{ID(first) + "," + ID(second)}, ""},
	} {
		h := http.Header{"Authorization": {"x"}}
		for _, v := range tc.values {
			h.Add("x-af-key-id", v)
		}
		if got := ids(both.ForHeader(h)); got != tc.want {
			t.Errorf("ForHeader(%q) = %q, want %q", tc.values, got, tc.want)
		}
	}
	// A service that has not been given a secret accepts nothing.
	var none *Ring
	if len(none.For("")) != 0 || len(none.ForHeader(http.Header{})) != 0 || none.Verify("", nil, nil) {
		t.Error("a missing ring has keys")
	}
}

func TestShares(t *testing.T) {
	both := ring(t, second, first)
	for name, tc := range map[string]struct {
		a, b *Ring
		want bool
	}{
		"current":  {both, ring(t, second, nil), true},
		"previous": {ring(t, first, nil), both, true},
		"none":     {both, ring(t, third, nil), false},
		"nil":      {both, nil, false},
	} {
		if tc.a.Shares(tc.b) != tc.want || tc.b.Shares(tc.a) != tc.want {
			t.Errorf("%s: want %t", name, tc.want)
		}
	}
}

func TestDerive(t *testing.T) {
	const label = "action-firewall/approval-v1"
	mac := hmac.New(sha256.New, first)
	mac.Write([]byte(label))
	want := mac.Sum(nil) // what v0.5 uses

	old := ring(t, first, nil).Derive(label)
	if !bytes.Equal(old.Current().Secret(), want) {
		t.Error("a derived secret differs from that of v0.5")
	}
	both := ring(t, second, first).Derive(label)
	previous, ok := both.Previous()
	if !ok || !bytes.Equal(previous.Secret(), want) || bytes.Equal(both.Current().Secret(), want) {
		t.Error("the derived secrets do not rotate with the master")
	}
	if ring(t, first, nil).Derive("other").Current().ID() == old.Current().ID() {
		t.Error("two labels give the same secret")
	}
}

func TestResolve(t *testing.T) {
	const label = "action-firewall/approval-v1"
	master := ring(t, second, first)
	derived := master.Derive(label)
	before, _ := derived.Previous()
	for name, tc := range map[string]struct {
		master            *Ring
		current, previous []byte
		want              []string
		err               error
	}{
		"derived":           {master, nil, nil, []string{derived.Current().ID(), before.ID()}, nil},
		"explicit":          {master, third, nil, []string{ID(third)}, nil},
		"explicit rotation": {master, third, first, []string{ID(third), ID(first)}, nil},
		"back to derived":   {ring(t, second, nil), nil, third, []string{derived.Current().ID(), ID(third)}, nil},
		"three secrets":     {master, nil, third, nil, ErrTwoRotations},
		"short":             {master, third[:20], nil, nil, ErrTooShort},
		"short previous":    {ring(t, second, nil), nil, third[:20], nil, ErrTooShort},
	} {
		r, err := Resolve(tc.current, tc.previous, tc.master, label)
		if !errors.Is(err, tc.err) {
			t.Errorf("%s: %v, want %v", name, err, tc.err)
		}
		var got []string
		if r != nil {
			for _, k := range r.Keys() {
				got = append(got, k.ID())
			}
		}
		if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	r := ring(t, first, second)
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x", "%q", "%d"} {
		for _, value := range []any{r, *r, r.Current(), r.Keys(), struct{ K Key }{r.Current()}} {
			out := fmt.Sprintf(format, value)
			for _, leak := range []string{"aaaa", "bbbb", "6161", "6262", "97 97", "0x61, 0x61"} {
				if strings.Contains(out, leak) {
					t.Errorf("%s of %T prints the secret: %.80s", format, value, out)
				}
			}
		}
	}
}
