package executor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var (
	newSecret = []byte("abcdefghijabcdefghijabcdefghijab")
	credTime  = time.Date(2026, 1, 2, 3, 4, 4, 0, time.UTC)
)

// Issued by v0.5 with credSecret for scopeV05 and PurposeQuery.
const queryV05 = "eyJ0ZW5hbnRfaWQiOiJ0ZW5hbnRfYSIsImFjdGlvbl9pZCI6ImFjdF8xIiwiYXR0ZW1wdF9pZCI6ImF0dF8xIiwidG9vbCI6InJlZnVuZF9vcmRlciIsInRhcmdldCI6" +
	"eyJ0eXBlIjoib3JkZXIiLCJpZCI6Im8xIn0sImFjdGlvbl9oYXNoIjoiaGFzaF8xIiwiZXhwIjoiMjAyNi0wMS0wMlQwMzowNDowNVoiLCJwdXJwb3NlIjoicXVlcnkifQ" +
	".nisRV-pvSk7FwsdmCFusSFXJWIkXfxPD1pnuLX7EVfg"

func scopeV05(purpose string) CredentialScope {
	return CredentialScope{TenantID: "tenant_a", ActionID: "act_1", AttemptID: "att_1", Tool: "refund_order",
		Target: envelope.TargetRef{Type: "order", ID: "o1"}, ActionHash: "hash_1", ExpiresAt: credTime.Add(time.Second), Purpose: purpose}
}

func ringOf(t *testing.T, current, previous []byte) *keys.Ring {
	t.Helper()
	ring, err := keys.NewRing(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// sent is the part of a request that a downstream verifies.
func sent(credential string, keyID ...string) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Bearer "+credential)
	for _, id := range keyID {
		h.Add("X-AF-Key-Id", id)
	}
	return h
}

func TestCredentialsNameTheirKey(t *testing.T) {
	ring := ringOf(t, newSecret, credSecret)
	for _, purpose := range []string{PurposeExecute, PurposeQuery} {
		verify, other := VerifyCredentialWith, VerifyQueryCredentialWith
		if purpose == PurposeQuery {
			verify, other = other, verify
		}
		cred, id, err := IssueCredentialWith(ring, scopeV05(purpose))
		if err != nil || id != keys.ID(newSecret) {
			t.Fatalf("%q: key %q, %v", purpose, id, err)
		}
		// The id is beside the credential, which itself stays that of v0.5.
		if plain, err := IssueCredential(newSecret, scopeV05(purpose)); err != nil || plain != cred {
			t.Errorf("%q: credential = %s, want %s, %v", purpose, cred, plain, err)
		}
		if got, err := verify(ringOf(t, newSecret, nil), sent(cred, id), credTime); err != nil || got != scopeV05(purpose) {
			t.Errorf("%q: scope = %+v, %v", purpose, got, err)
		}
		if _, err := other(ring, sent(cred, id), credTime); !errors.Is(err, ErrInvalidCredential) {
			t.Errorf("%q: valid for the other purpose: %v", purpose, err)
		}
		if _, err := verify(ring, sent(cred, id), credTime.Add(time.Second)); !errors.Is(err, ErrInvalidCredential) {
			t.Errorf("%q: valid after its end: %v", purpose, err)
		}
	}
	if _, err := VerifyQueryCredentialWith(ring, sent(queryV05), credTime); err != nil {
		t.Errorf("the query credential of v0.5: %v", err)
	}
	if _, _, err := IssueCredentialWith(nil, scopeV05("")); err == nil {
		t.Error("a credential was issued without a secret")
	}
	if _, _, err := IssueCredentialWith(ring, scopeV05("admin")); err == nil {
		t.Error("an unknown purpose was signed")
	}
}

func TestVerifyCredentialWithRefusesOtherKeys(t *testing.T) {
	ring := ringOf(t, newSecret, credSecret)
	approvals := ringOf(t, []byte(strings.Repeat("x", 32)), nil)
	cred, err := IssueCredential(credSecret, scopeV05(""))
	if err != nil {
		t.Fatal(err)
	}
	payload, signature, _ := strings.Cut(cred, ".")
	for name, tc := range map[string]struct {
		ring    *keys.Ring
		header  http.Header
		unknown bool
	}{
		"id of the other secret":      {ring, sent(cred, keys.ID(newSecret)), false},
		"id of the approval secret":   {ring, sent(cred, approvals.Current().ID()), true},
		"empty id":                    {ring, sent(cred, ""), true},
		"id in capital letters":       {ring, sent(cred, strings.ToUpper(keys.ID(credSecret))), true},
		"two ids":                     {ring, sent(cred, keys.ID(credSecret), keys.ID(credSecret)), true},
		"no secret":                   {nil, sent(cred), true},
		"other secret":                {approvals, sent(cred), false},
		"no credential":               {ring, http.Header{}, false},
		"line break in the signature": {ring, sent(payload + "." + signature[:9] + "\n" + signature[9:]), false},
	} {
		got, err := VerifyCredentialWith(tc.ring, tc.header, credTime)
		if !errors.Is(err, ErrInvalidCredential) || errors.Is(err, ErrUnknownKey) != tc.unknown || got != (CredentialScope{}) {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	if _, err := VerifyCredentialWith(ring, sent(cred, keys.ID(credSecret)), credTime); err != nil {
		t.Errorf("the right id: %v", err)
	}
	// Somebody may have set the same secret for both. An approval token still permits
	// no execution.
	token, err := staging.IssueApprovalTokenWith(ring, staging.ApprovalClaims{TokenID: "apr_1", TenantID: "tenant_a", ActionID: "act_1",
		RouteID: "finance", ActionHash: "hash_1", ExpiresAt: credTime.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyCredentialWith(ring, sent(token), credTime); !errors.Is(err, ErrInvalidCredential) {
		t.Errorf("an approval token was accepted as a credential: %v", err)
	}
}

func TestHTTPExecutorSendsTheKeyID(t *testing.T) {
	var logs bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(before) })
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Values("X-AF-Key-Id")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	ex := HTTPQueryExecutor{HTTPExecutor: HTTPExecutor{Endpoint: srv.URL}, QueryEndpoint: srv.URL}

	for _, id := range []string{"", "0123456789abcdef"} {
		req := redirectRequest()
		req.Credential, req.CredentialKeyID = "cred-text", id
		query := QueryRequest{TenantID: "t1", ActionID: "act_1", AttemptID: "att_1", IdempotencyKey: "k", ActionHash: "h", Credential: "cred-text", CredentialKeyID: id}
		for name, call := range map[string]func(){
			"execution": func() {
				if out := Run(context.Background(), ex, req); out.State != staging.Failed || out.FailureReason != "DOWNSTREAM_REJECTED" {
					t.Errorf("outcome = %+v", out)
				}
			},
			"query": func() {
				if res := RunQuery(context.Background(), ex, query); res.Status != QueryIndeterminate || res.Reason != "HTTP_401" {
					t.Errorf("answer = %+v", res)
				}
			},
		} {
			logs.Reset()
			got = nil
			call()
			if strings.Join(got, "|") != id || (len(got) == 0) != (id == "") {
				t.Errorf("%s: X-AF-Key-Id = %q, want %q", name, got, id)
			}
			// It is the only trace of a rotation in the wrong order that names the key.
			if text := logs.String(); strings.Contains(text, "key_id=0123456789abcdef") != (id != "") || strings.Contains(text, "cred-text") {
				t.Errorf("%s with key %q: log = %q", name, id, text)
			}
		}
	}
}
