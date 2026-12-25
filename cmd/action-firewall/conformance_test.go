package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ZhangX-Byte/action-firewall/sdk"
)

const (
	conformanceSecret   = "conformance-current-0123456789-012345"
	conformancePrevious = "conformance-former-0123456789-0123456"
	voucherActions      = "../../examples/voucher-service/actions/send_voucher"
)

// testedService is a service with handlers of the SDK, of which a test replaces some.
type testedService struct {
	effects atomic.Int32
	mux     map[string]http.Handler
	flags   []string
}

func newTestedService(t *testing.T, previous string) *testedService {
	t.Helper()
	clearSettings(t)
	t.Setenv("VOUCHER_FACT_TOKEN", "voucher-facts-0123456789")
	t.Setenv("VOUCHER_CREDENTIAL_SECRET", conformanceSecret)
	t.Setenv("VOUCHER_CREDENTIAL_SECRET_PREVIOUS", conformancePrevious)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := &testedService{mux: map[string]http.Handler{}}
	k, err := sdk.NewKeys(conformanceSecret, previous)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := sdk.FactProvider{Token: "voucher-facts-0123456789", Logger: quiet, Lookup: func(_ context.Context, q sdk.FactsRequest) (sdk.Facts, error) {
		if !strings.HasPrefix(q.Target.ID, "cust_") {
			return sdk.Facts{}, sdk.ErrNotFound
		}
		return sdk.Facts{Version: "1", Values: map[string]any{"customer_active": true, "reason_confirmed": true}}, nil
	}}.Handler()
	if err != nil {
		t.Fatal(err)
	}
	s.mux["/facts"] = facts
	s.mux["/execute"], s.mux["/query"], err = sdk.Executor{Keys: k, Ledger: sdk.NewMemoryLedger(), Logger: quiet, Execute: func(context.Context, sdk.Execution) (any, error) {
		return map[string]any{"voucher": s.effects.Add(1)}, nil
	}}.Handlers()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.mux[r.URL.Path].ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	s.flags = []string{"-bundle", voucherActions, "-facts-url", srv.URL + "/facts", "-execute-url", srv.URL + "/execute", "-query-url", srv.URL + "/query",
		"-target", "cust_1,cust_2", "-arguments", `{"amount":80,"reason":"late_delivery"}`, "-timeout", "2s"}
	return s
}

// run returns the exit code and the report.
func (s *testedService) run(flags ...string) (int, string) {
	var out strings.Builder
	err := run(append([]string{"conformance"}, append(s.flags, flags...)...), nil, &out)
	var exit *exitError
	switch {
	case err == nil:
		return 0, out.String()
	case errors.As(err, &exit):
		return exit.code, out.String() + err.Error()
	}
	return -1, out.String() + err.Error()
}

func TestConformanceNeedsATestSystem(t *testing.T) {
	s := newTestedService(t, conformancePrevious)
	code, report := s.run()
	if code != 2 || !strings.Contains(report, "-this-is-a-test-system") || s.effects.Load() != 0 {
		t.Errorf("%d %s", code, report)
	}
	for name, flags := range map[string][]string{
		"arguments": {"-arguments", `{"amount":"x"}`},
		"target":    {"-target", "a b"},
		"tool":      {"-tool", "x"},
		"url":       {"-query-url", "nonsense"},
	} {
		if code, report := s.run(append(flags, "-this-is-a-test-system")...); code != 2 || s.effects.Load() != 0 {
			t.Errorf("%s: %d %s", name, code, report)
		}
	}
	t.Setenv("VOUCHER_CREDENTIAL_SECRET", "")
	if code, report := s.run("-this-is-a-test-system"); code != 2 || !strings.Contains(report, "VOUCHER_CREDENTIAL_SECRET") {
		t.Errorf("no secret: %d %s", code, report)
	}
}

func TestConformanceOfTheSDK(t *testing.T) {
	s := newTestedService(t, conformancePrevious)
	code, report := s.run("-this-is-a-test-system")
	if code != 0 || strings.Contains(report, "WRONG") || strings.Contains(report, "not tested") || s.effects.Load() != 2 {
		t.Errorf("exit %d after %d effects\n%s", code, s.effects.Load(), report)
	}
	for _, secret := range []string{conformanceSecret, conformancePrevious, "voucher-facts-0123456789"} {
		if strings.Contains(report, secret) {
			t.Error("the report contains a secret")
		}
	}
	// The same without a bundle.
	s.flags = append(s.flags[2:], "-tool", "send_voucher", "-target-type", "customer", "-tenant", "shop", "-request-facts", "customer_active,reason_confirmed",
		"-fact-token-env", "VOUCHER_FACT_TOKEN", "-secret-env", "VOUCHER_CREDENTIAL_SECRET")
	if code, report := s.run("-this-is-a-test-system"); code != 0 || s.effects.Load() != 4 {
		t.Errorf("without a bundle: exit %d\n%s", code, report)
	}
}

func TestConformanceFindsMistakes(t *testing.T) {
	answer := func(status int, body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		})
	}
	// always answers a query for its own key with the same result.
	always := func(result string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			_ = json.NewEncoder(w).Encode(map[string]any{"protocol": "exec/v2", "idempotency_key": body["idempotency_key"], "result": result})
		})
	}
	for name, tc := range map[string]struct {
		previous string
		change   func(*testedService)
		want     []string
	}{
		"facts of another shape": {change: func(s *testedService) {
			s.mux["/facts"] = answer(200, `{"customer_active":true}`)
		}, want: []string{"WRONG      facts: the gateway cannot use the answer", "not tested the execution"}},
		"facts for everybody": {change: func(s *testedService) {
			real := s.mux["/facts"]
			s.mux["/facts"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				r.Header.Set("Authorization", "Bearer voucher-facts-0123456789")
				real.ServeHTTP(w, r)
			})
		}, want: []string{"facts: answered with a wrong token"}},
		"no look at the credential": {change: func(s *testedService) {
			s.mux["/execute"] = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "SUCCEEDED", "voucher": s.effects.Add(1)})
			})
			s.mux["/query"] = always("APPLIED")
		}, want: []string{"without a credential: applied", "nobody knows: applied", "wrong signature: applied", "another action: applied", "for queries: applied", "expired credential: applied",
			"WRONG      the same request again: another receipt", "WRONG      query for something unknown: APPLIED", "WRONG      query without a credential: answered", "WRONG      query with an expired credential: answered"}},
		"errors instead of refusals": {change: func(s *testedService) {
			s.mux["/execute"] = answer(500, `oops`)
			s.mux["/query"] = answer(404, ``)
		}, want: []string{"without a credential: HTTP 500", "query for something unknown: HTTP 404, but only 200 counts", "WRONG      execution: HTTP 500"}},
		"the second request is refused": {change: func(s *testedService) {
			real := s.mux["/execute"]
			var seen sync.Map
			s.mux["/execute"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				key := r.Header.Get("Idempotency-Key")
				var duplicate bool
				if r.Header.Get("Authorization") != "" {
					_, duplicate = seen.LoadOrStore(key, true)
				} else {
					_, duplicate = seen.Load(key)
				}
				if duplicate {
					answer(409, `duplicate`).ServeHTTP(w, r)
					return
				}
				real.ServeHTTP(w, r)
			})
		}, want: []string{"WRONG      the same request again: HTTP 409"}},
		"no status": {change: func(s *testedService) {
			real := s.mux["/execute"]
			s.mux["/execute"] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				if real.ServeHTTP(rec, r); rec.Code == 200 {
					answer(200, `{"voucher":1}`).ServeHTTP(w, r)
					return
				}
				w.WriteHeader(rec.Code)
			})
		}, want: []string{"UNKNOWN (DOWNSTREAM_AMBIGUOUS)"}},
		"a query that forgets": {change: func(s *testedService) { s.mux["/query"] = always("NOT_APPLIED") },
			want: []string{"WRONG      query after the execution: NOT_APPLIED instead of APPLIED", "query signed with a secret that nobody knows: answered"}},
		"too slow": {change: func(s *testedService) {
			s.mux["/execute"] = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				select {
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}
			})
		}, want: []string{"no answer within 2s", "not tested everything else"}},
		"only one secret": {previous: "-", want: []string{"WRONG      query signed with the previous secret"}},
	} {
		t.Run(name, func(t *testing.T) {
			previous := conformancePrevious
			if tc.previous == "-" {
				previous = ""
			}
			s := newTestedService(t, previous)
			if tc.change != nil {
				tc.change(s)
			}
			code, report := s.run("-this-is-a-test-system")
			if code != 1 {
				t.Errorf("exit code %d", code)
			}
			for _, want := range tc.want {
				if !strings.Contains(report, want) {
					t.Errorf("no %q", want)
				}
			}
			if t.Failed() {
				t.Log("\n" + report)
			}
		})
	}
}
