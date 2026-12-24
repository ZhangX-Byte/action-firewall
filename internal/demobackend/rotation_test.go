package demobackend

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

var newSecret = []byte("abcdefghijabcdefghijabcdefghijab")

func (r *rig) ring(current, previous []byte) *keys.Ring {
	r.Helper()
	ring, err := keys.NewRing(current, previous)
	if err != nil {
		r.Fatal(err)
	}
	return ring
}

// send executes and queries as a gateway with this ring does.
func (r *rig) send(gateway *keys.Ring, a action) (executor.Outcome, executor.QueryResult) {
	r.Helper()
	req := r.request(a)
	var err error
	if req.Credential, req.CredentialKeyID, err = executor.IssueCredentialWith(gateway, r.scope(a, executor.PurposeExecute)); err != nil {
		r.Fatal(err)
	}
	out := executor.Run(context.Background(), r.ex, req)
	query := executor.QueryRequest{TenantID: WorkspaceEngineering, ActionID: a.id, AttemptID: a.attempt, IdempotencyKey: a.key, ActionHash: a.hash}
	if query.Credential, query.CredentialKeyID, err = executor.IssueCredentialWith(gateway, r.scope(a, executor.PurposeQuery)); err != nil {
		r.Fatal(err)
	}
	return out, executor.RunQuery(context.Background(), r.ex, query)
}

func TestRotationOfTheCredentialSecret(t *testing.T) {
	r := newRig(t)
	before, both, after := r.ring(credSecret, nil), r.ring(newSecret, credSecret), r.ring(newSecret, nil)
	n := 0
	next := func() action {
		n++
		id := string(rune('a' + n))
		// Every effect gives the database another version, so each action has a target
		// state of its own only through a reset.
		r.b.Reset()
		return action{"act_" + id, "att_" + id, "key_" + id, "hash_" + id, "db-meta-v1"}
	}
	inFlight := first()
	oldRequest := r.request(inFlight) // of v0.5, without a key id

	for _, step := range []struct {
		name                string
		gateway, downstream *keys.Ring
	}{
		{"before", before, before},
		{"1. the downstream learns the new secret", before, both},
		{"2. the gateway switches", both, both},
		{"3. the gateway drops the old secret", after, both},
		{"4. the downstream drops it too", after, after},
	} {
		r.b.SetCredentialKeys(step.downstream)
		out, answer := r.send(step.gateway, next())
		if out.State != staging.Succeeded || answer.Status != executor.QueryApplied {
			t.Errorf("%s: %+v, %+v", step.name, out, answer)
		}
		if step.downstream != after {
			r.b.Reset()
			if out := executor.Run(context.Background(), r.ex, oldRequest); out.State != staging.Succeeded {
				t.Errorf("%s: a request of v0.5 that was on its way: %+v", step.name, out)
			}
		}
	}

	// In the wrong order nothing happens downstream and every action fails visibly. An
	// unknown result stays unknown: nobody concludes that nothing was applied.
	for _, wrong := range []struct {
		name                string
		gateway, downstream *keys.Ring
	}{
		{"the gateway first", both, before},
		{"the downstream drops the old secret too early", before, after},
		{"the downstream has no secret", after, nil},
	} {
		r.b.SetCredentialKeys(wrong.downstream)
		out, answer := r.send(wrong.gateway, next())
		if out.State != staging.Failed || out.FailureClass != staging.FailureDownstreamRejected {
			t.Errorf("%s: %+v", wrong.name, out)
		}
		if answer.Status != executor.QueryIndeterminate || answer.Reason != "HTTP_401" {
			t.Errorf("%s: query = %+v", wrong.name, answer)
		}
		if j := r.b.Journal(); len(j.Received) != 0 || len(j.Applied) != 0 {
			t.Errorf("%s: journal = %+v", wrong.name, j)
		}
	}
}

// A downstream that knows only the secret of its own tool can neither be reached with
// nor forge anything for the global one (ADR 0001 section 11, executor.secret_env).
func TestToolWithItsOwnSecret(t *testing.T) {
	r := newRig(t)
	global, own := r.ring(credSecret, nil), r.ring(newSecret, nil)
	r.b.SetCredentialKeys(own)
	if out, answer := r.send(global, first()); out.State != staging.Failed || answer.Status != executor.QueryIndeterminate {
		t.Errorf("the global secret: %+v, %+v", out, answer)
	}
	if out, answer := r.send(own, first()); out.State != staging.Succeeded || answer.Status != executor.QueryApplied {
		t.Errorf("the own secret: %+v, %+v", out, answer)
	}
	other := newRig(t) // the downstream of another tool
	if out, answer := other.send(own, first()); out.State != staging.Failed || answer.Status != executor.QueryIndeterminate {
		t.Errorf("a credential of one downstream was accepted by another: %+v, %+v", out, answer)
	}
}

// A service written for v0.5 checks the signature itself and knows no key ids.
func TestDownstreamOfV05(t *testing.T) {
	r := newRig(t)
	v05 := func(header http.Header, purpose string) bool {
		payload, signature, _ := strings.Cut(strings.TrimPrefix(header.Get("Authorization"), "Bearer "), ".")
		mac := hmac.New(sha256.New, credSecret)
		if purpose != "" {
			mac.Write([]byte("action-firewall/credential/" + purpose + "\x00"))
		}
		mac.Write([]byte(payload))
		return hmac.Equal([]byte(signature), []byte(base64.RawURLEncoding.EncodeToString(mac.Sum(nil))))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/query" {
			if !v05(req.Header, "query") {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(executor.HTTPQueryAnswer{Protocol: executor.ProtocolV2, IdempotencyKey: first().key, Result: executor.QueryApplied})
			return
		}
		if !v05(req.Header, "") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"status":"SUCCEEDED"}`))
	}))
	defer srv.Close()
	r.ex.Endpoint, r.ex.QueryEndpoint = srv.URL+"/execute", srv.URL+"/query"
	if out, answer := r.send(r.ring(credSecret, newSecret), first()); out.State != staging.Succeeded || answer.Status != executor.QueryApplied {
		t.Errorf("signed with its secret: %+v, %+v", out, answer)
	}
	if out, _ := r.send(r.ring(newSecret, credSecret), first()); out.State != staging.Failed {
		t.Errorf("signed with a secret it does not know: %+v", out)
	}
}
