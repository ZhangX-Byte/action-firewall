package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ZhangX-Byte/action-firewall/internal/bundle"
	"github.com/ZhangX-Byte/action-firewall/internal/envelope"
	"github.com/ZhangX-Byte/action-firewall/internal/executor"
	"github.com/ZhangX-Byte/action-firewall/internal/facts"
	"github.com/ZhangX-Byte/action-firewall/internal/identity"
	"github.com/ZhangX-Byte/action-firewall/internal/keys"
	"github.com/ZhangX-Byte/action-firewall/internal/staging"
)

const conformanceUsage = `Usage: action-firewall conformance -bundle DIR -target ID -arguments JSON -this-is-a-test-system [flags]
Calls the running service behind a tool like the gateway does, also in the ways that it has to refuse, and says what
is right and what is wrong. It uses the variables for the token and the secret that the bundle names.

It really applies the action, two times if all goes well, and more often if the service accepts what it has to
refuse. So it needs a test system and a target that the action can be applied to; -target one,two uses the second one
for the second time.

Without -bundle: -tool, -target-type, -tenant, -execute-url, and -facts-url with -request-facts or -query-url if there are.
Exit code 1 means that something is wrong, 2 that the service was not tested.
`

const gatewayCredentialSecret = "ACTION_FIREWALL_CREDENTIAL_SECRET"

// conformanceTarget is what a gateway would know about the service.
type conformanceTarget struct {
	tool             envelope.ToolRef
	tenant, actor    string
	targets          []envelope.TargetRef
	arguments        json.RawMessage
	facts            *facts.HTTPProvider // nil if the tool has none
	requested        []string
	execute, query   string // no query URL with exec/v1
	verifies         bool
	secrets          *keys.Ring
	timeout          time.Duration
	previousVariable string
}

// conformance keeps the report and what the tests have done.
type conformance struct {
	conformanceTarget
	out     io.Writer
	wrongs  int
	effects []string
	slowest time.Duration
	number  int // of the action
	run     string
}

func runConformance(args []string, out io.Writer) error {
	target, err := conformanceArguments(args, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return &exitError{code: 2, err: err}
	}
	defer silenceLog()()
	run, err := identity.RandomID("")
	if err != nil {
		return &exitError{code: 2, err: err}
	}
	c := &conformance{conformanceTarget: *target, out: out, run: run[:12]}
	c.test(context.Background())
	fmt.Fprintln(out)
	if len(c.effects) > 0 {
		fmt.Fprintf(out, "Applied, as far as the answers say: %s. Look into the service: each of them has to be there exactly once.\n", strings.Join(c.effects, ", "))
	}
	if c.wrongs > 0 {
		return &exitError{code: 1, err: fmt.Errorf("%d of the checks found something wrong", c.wrongs)}
	}
	fmt.Fprintln(out, "Nothing wrong was found.")
	return nil
}

// silenceLog drops what the code of the gateway logs about every refusal: the report says it
// better. The package log has to be restored too, because slog redirects it.
func silenceLog() (restore func()) {
	logger, output, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	return func() {
		slog.SetDefault(logger)
		log.SetOutput(output)
		log.SetFlags(flags)
	}
}

func conformanceArguments(args []string, out io.Writer) (*conformanceTarget, error) {
	flags := flag.NewFlagSet("conformance", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.Usage = func() {
		fmt.Fprint(out, conformanceUsage)
		flags.PrintDefaults()
	}
	dir := flags.String("bundle", "", "directory of the action bundle")
	factsURL := flags.String("facts-url", "", "fact endpoint, instead of that of the bundle")
	executeURL := flags.String("execute-url", "", "execution endpoint, instead of that of the bundle")
	queryURL := flags.String("query-url", "", "query endpoint, instead of that of the bundle")
	tool := flags.String("tool", "", "name of the tool, without a bundle")
	toolVersion := flags.String("tool-version", "1", "version of the tool, without a bundle")
	targetType := flags.String("target-type", "", "type of the target, without a bundle")
	requestFacts := flags.String("request-facts", "", "names of the facts, separated by commas, without a bundle")
	tokenEnv := flags.String("fact-token-env", gatewayFactToken, "variable with the token for the facts, without a bundle")
	secretEnv := flags.String("secret-env", gatewayCredentialSecret, "variable with the credential secret, without a bundle")
	tenant := flags.String("tenant", "", "tenant; by default the first of the bundle")
	actor := flags.String("actor", "conformance", "id of the actor")
	targets := flags.String("target", "", "id of a target in the test system that the action can be applied to; more than one with commas")
	arguments := flags.String("arguments", "", "the arguments of the action as a JSON object")
	timeout := flags.Duration("timeout", 0, "for one call; by default that of the bundle or 10s")
	confirmed := flags.Bool("this-is-a-test-system", false, "confirm that the service is a test system: the action is really applied there")
	if err := flags.Parse(args); err != nil {
		return nil, err
	}
	given := givenFlags(flags)
	switch {
	case flags.NArg() != 0:
		return nil, errors.New("unexpected arguments")
	case !*confirmed:
		return nil, errors.New("this command really applies the action, several times and also with requests that a service has to refuse. " +
			"Nothing was sent. If the service is a test system, say so with -this-is-a-test-system")
	case *targets == "" || *arguments == "":
		return nil, errors.New("-target and -arguments are required")
	case *timeout < 0 || *timeout > 10*time.Minute:
		return nil, errors.New("-timeout has to be at most 10m")
	}
	demo := demoModeSet()
	settings := bundleSettings{Demo: demo, FactToken: demoFactToken(demo)}
	t := &conformanceTarget{actor: *actor, tenant: *tenant, timeout: 10 * time.Second}
	var provider facts.HTTPProvider
	tokenVariable, secretVariable := *tokenEnv, *secretEnv
	var err error
	if *dir != "" {
		for _, name := range []string{"tool", "tool-version", "target-type", "request-facts", "fact-token-env", "secret-env"} {
			if given[name] {
				return nil, fmt.Errorf("-%s is in the bundle", name)
			}
		}
		// Variables are looked at below: here a missing one would only be one of many mistakes.
		b, err := bundle.LoadDir(*dir, bundle.Options{Inspectors: inspectors(), CheckSecret: func(string) error { return nil }})
		if err != nil {
			return nil, err
		}
		def := b.Engine.Definition()
		normalized, err := def.Arguments.Normalize([]byte(*arguments))
		if err != nil {
			return nil, fmt.Errorf("-arguments: %w", err)
		}
		if t.arguments, err = json.Marshal(normalized); err != nil {
			return nil, err
		}
		t.tool, *targetType, t.requested = def.Tool, def.TargetType, def.Facts.Requested
		if t.tenant == "" && b.Access.Tenants[0] != "*" {
			t.tenant = b.Access.Tenants[0]
		}
		if b.Facts != nil {
			provider = facts.HTTPProvider{Endpoint: b.Facts.Endpoint, Protocol: b.Facts.Protocol, SendArguments: b.Facts.SendArguments, Rules: facts.Rules{MaxAge: b.Facts.MaxAge}}
			tokenVariable = b.Facts.TokenEnv
		}
		t.execute, t.query, t.verifies = b.Executor.Endpoint, b.Executor.QueryEndpoint, b.Executor.VerifiesCredential
		t.timeout = cmp.Or(b.Executor.Timeout, t.timeout)
		secretVariable = cmp.Or(b.Executor.SecretEnv, secretVariable)
		if *factsURL != "" && b.Facts == nil || *queryURL != "" && t.query == "" {
			return nil, errors.New("the bundle has no such endpoint that a flag could replace")
		}
	} else {
		var object map[string]any
		if json.Unmarshal([]byte(*arguments), &object) != nil || object == nil {
			return nil, errors.New("-arguments is no JSON object")
		}
		t.arguments = json.RawMessage(*arguments)
		t.tool = envelope.ToolRef{Name: *tool, Version: *toolVersion}
		if *requestFacts != "" {
			t.requested = strings.Split(*requestFacts, ",")
		}
		if t.tool.Name == "" || *targetType == "" || *executeURL == "" || (*factsURL == "") != (len(t.requested) == 0) {
			return nil, errors.New("without -bundle, -tool, -target-type and -execute-url are required, and -facts-url and -request-facts belong together")
		}
		provider = facts.HTTPProvider{Protocol: facts.ProtocolV2, Rules: facts.Rules{MaxAge: bundle.DefaultFactMaxAge}}
		for name := range object {
			provider.SendArguments = append(provider.SendArguments, name)
		}
		slices.Sort(provider.SendArguments)
	}
	if t.tenant == "" {
		return nil, errors.New("-tenant is required")
	}
	t.timeout = cmp.Or(*timeout, t.timeout)
	for _, id := range strings.Split(*targets, ",") {
		t.targets = append(t.targets, envelope.TargetRef{Type: *targetType, ID: id})
	}
	for _, id := range append(strings.Split(*targets, ","), t.tenant, t.actor) {
		if !envelope.ValidIdentifier(id) {
			return nil, fmt.Errorf("%q is no id that the gateway would accept", id)
		}
	}
	provider.Endpoint = cmp.Or(*factsURL, provider.Endpoint)
	t.execute, t.query = cmp.Or(*executeURL, t.execute), cmp.Or(*queryURL, t.query)
	for name, endpoint := range map[string]string{"facts": provider.Endpoint, "execution": t.execute, "query": t.query} {
		if u, err := url.Parse(endpoint); endpoint != "" && (err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "") {
			return nil, fmt.Errorf("the %s endpoint is no http(s) URL", name) // which may be a secret
		}
	}
	if provider.Endpoint != "" {
		if provider.Token = settings.token(tokenVariable); provider.Token == "" {
			return nil, fmt.Errorf("%s is not set", tokenVariable)
		}
		provider.Rules.RequireAll, provider.Rules.MaxSkew = true, 5*time.Second
		t.facts = &provider
	}
	t.previousVariable = secretVariable + bundle.PreviousSuffix
	if secretVariable == gatewayCredentialSecret {
		t.secrets, err = bundle.CredentialKeys(secretVariable, os.Getenv, refusePlaceholder(demo))
	} else {
		t.secrets, err = settings.credentialKeys(secretVariable)
	}
	return t, err
}

func (c *conformance) line(kind, format string, args ...any) {
	fmt.Fprintf(c.out, "%-10s %s\n", kind, fmt.Sprintf(format, args...))
}

func (c *conformance) ok(format string, args ...any)     { c.line("ok", format, args...) }
func (c *conformance) note(format string, args ...any)   { c.line("note", format, args...) }
func (c *conformance) notRun(format string, args ...any) { c.line("not tested", format, args...) }
func (c *conformance) wrong(format string, args ...any) {
	c.wrongs++
	c.line("WRONG", format, args...)
}

func (c *conformance) test(ctx context.Context) {
	c.line("tool", "%s %s for tenant %s, credential key %s", c.tool.Name, c.tool.Version, c.tenant, c.secrets.Current().ID())
	if c.facts == nil {
		c.notRun("facts: the tool requests none")
	} else if !c.testFacts(ctx) {
		c.notRun("the execution: it needs facts first")
		return
	}
	if !c.testRefusals(ctx) {
		return
	}
	if c.query == "" {
		c.notRun("the query: exec/v1 has none, so a person has to resolve every lost answer")
	} else {
		c.testQuery(ctx)
	}
	if c.testExecution(ctx) {
		c.testHangUp(ctx)
	}
	if c.slowest > c.timeout/2 {
		c.note("the slowest answer took %s of the %s that the gateway waits. A later one is an unknown result", c.slowest.Round(time.Millisecond), c.timeout)
	}
}

// action is one attempt of one action, made with the code of the gateway.
type conformanceAction struct {
	env     envelope.ActionEnvelope
	request executor.Request
}

func (c *conformance) action(target envelope.TargetRef) conformanceAction {
	c.number++
	id := fmt.Sprintf("conformance_%s_%d", c.run, c.number)
	env := envelope.ActionEnvelope{ContractVersion: envelope.ContractVersion, RequestID: "req_" + id, ActionID: "act_" + id,
		TrustedContext: envelope.TrustedContext{TenantID: c.tenant, Actor: envelope.Principal{Type: "user", ID: c.actor}, Nonce: "nonce_" + id},
		Action:         envelope.UntrustedAction{Tool: c.tool, Target: target, Arguments: c.arguments}}
	hash, err := env.ActionHash()
	if err != nil { // the arguments are JSON
		panic(err)
	}
	return conformanceAction{env: env, request: executor.Request{Envelope: env, ActionHash: hash, AttemptID: "att_" + id,
		IdempotencyKey: fmt.Sprintf("%x", c.secrets.Current().MAC([]byte("action-firewall/conformance/"+id)))}}
}

// credential signs for an attempt. Everything about it can be wrong on purpose.
func (c *conformance) credential(a conformanceAction, ring *keys.Ring, purpose string, lifetime time.Duration) (credential, keyID string) {
	r := a.request
	credential, keyID, err := executor.IssueCredentialWith(ring, executor.CredentialScope{TenantID: c.tenant, ActionID: a.env.ActionID, AttemptID: r.AttemptID,
		Tool: c.tool.Name, Target: a.env.Action.Target, ActionHash: r.ActionHash, ExpiresAt: time.Now().Add(lifetime).UTC(), Purpose: purpose})
	if err != nil { // the ring was checked
		panic(err)
	}
	return credential, keyID
}

func (c *conformance) lifetime() time.Duration { return c.timeout + 30*time.Second }

// probe is the transport of one call.
type probe struct {
	edit   func(http.Header)
	hangUp bool // as soon as the request is sent
	status int
	err    error
}

func (p *probe) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if p.edit != nil {
		p.edit(r.Header)
	}
	if p.hangUp {
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		r = r.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { cancel() }}))
	}
	res, err := http.DefaultTransport.RoundTrip(r)
	if p.err = err; err == nil {
		p.status = res.StatusCode
	}
	return res, err
}

func (c *conformance) send(ctx context.Context, r executor.Request, p *probe) executor.Outcome {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	start := time.Now()
	out := executor.Run(ctx, executor.HTTPExecutor{Endpoint: c.execute, Client: &http.Client{Transport: p}}, r)
	c.slowest = max(c.slowest, time.Since(start))
	return out
}

func (c *conformance) ask(ctx context.Context, a conformanceAction, ring *keys.Ring, purpose string, lifetime time.Duration, edit func(http.Header)) (executor.QueryResult, *probe) {
	p := &probe{edit: edit}
	credential, keyID := c.credential(a, ring, purpose, lifetime)
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	start := time.Now()
	res := executor.RunQuery(ctx, executor.HTTPQueryExecutor{HTTPExecutor: executor.HTTPExecutor{Client: &http.Client{Transport: p}}, QueryEndpoint: c.conformanceTarget.query},
		executor.QueryRequest{TenantID: c.tenant, ActionID: a.env.ActionID, AttemptID: a.request.AttemptID, IdempotencyKey: a.request.IdempotencyKey,
			ActionHash: a.request.ActionHash, Credential: credential, CredentialKeyID: keyID})
	c.slowest = max(c.slowest, time.Since(start))
	return res, p
}

// answered says in words what came back.
func (p *probe) answered(timeout time.Duration) string {
	var timed interface{ Timeout() bool }
	var dial *net.OpError
	switch {
	case p.err == nil:
		return fmt.Sprintf("HTTP %d", p.status)
	case errors.As(p.err, &dial) && dial.Op == "dial":
		return "no connection"
	case errors.Is(p.err, context.DeadlineExceeded), errors.As(p.err, &timed) && timed.Timeout():
		return fmt.Sprintf("no answer within %s", timeout)
	}
	return "a lost connection"
}

func (c *conformance) hint(p *probe) string {
	if p.status != http.StatusUnauthorized {
		return ""
	}
	return ". Does the service know the secret with the key id " + c.secrets.Current().ID() + "?"
}

func concluded(out executor.Outcome) string {
	s := string(out.State)
	if out.FailureReason != "" {
		s += " (" + out.FailureReason + ")"
	}
	if len(out.Result) > 0 {
		s += ", result " + short(out.Result)
	}
	return s
}

func short(raw []byte) string {
	s := strings.ToValidUTF8(string(raw), "?")
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "") + "..."
	}
	return s
}

func (c *conformance) fetch(ctx context.Context, a conformanceAction, token string) (facts.Snapshot, error) {
	p := *c.facts
	p.Token = token
	start := time.Now()
	snap, err := facts.Fetch(ctx, p, facts.Query{TenantID: c.tenant, Target: a.env.Action.Target, RequestedFacts: c.requested, ActionID: a.env.ActionID,
		ActionHash: a.request.ActionHash, Tool: c.tool, Arguments: c.arguments})
	if took := time.Since(start); took > facts.DefaultTimeout/2 {
		c.note("facts: the answer took %s, and the gateway waits %s", took.Round(time.Millisecond), facts.DefaultTimeout)
	}
	return snap, err
}

func (c *conformance) testFacts(ctx context.Context) bool {
	target := c.targets[0]
	first := c.action(target)
	snap, err := c.fetch(ctx, first, c.facts.Token)
	if err != nil {
		c.wrong("facts: the gateway cannot use the answer: %v. It would permit nothing", err)
		return false
	}
	c.ok("facts: %s, version %q", strings.Join(c.requested, ", "), snap.SourceVersion)
	if _, err := c.fetch(ctx, c.action(target), c.facts.Token); err != nil {
		c.wrong("facts: a second question, for another action, fails: %v", err)
	}
	if _, err := c.fetch(ctx, first, "wrong-"+c.run); err == nil {
		c.wrong("facts: answered with a wrong token. Everybody who reaches the endpoint can read them")
	} else {
		c.ok("facts: refused with a wrong token")
	}
	nobody := envelope.TargetRef{Type: target.Type, ID: "conformance-" + c.run}
	if _, err := c.fetch(ctx, c.action(nobody), c.facts.Token); err == nil {
		c.note("facts: there is an answer for a target that does not exist. Make sure that the rules deny an action with these facts")
	} else {
		c.ok("facts: none for a target that does not exist")
	}
	return true
}

// testRefusals sends requests that must not be applied. It returns false if the service
// cannot be reached at all.
func (c *conformance) testRefusals(ctx context.Context) bool {
	stranger := strangerKeys()
	current := c.secrets
	sent := map[string]conformanceAction{}
	mayApply := false
	try := func(name string, credential func(a conformanceAction) (string, string), edit func(http.Header)) bool {
		a := c.action(c.targets[0])
		a.request.Credential, a.request.CredentialKeyID = credential(a)
		a.request.FactSourceVersion = c.version(ctx, a)
		p := &probe{edit: edit}
		out := c.send(ctx, a.request, p)
		sent[name] = a
		switch {
		case p.err != nil:
			c.wrong("execution %s: %s. The gateway would take that for an unknown result", name, p.answered(c.timeout))
			return false
		case out.State == staging.Failed:
			c.ok("execution %s: refused with HTTP %d", name, p.status)
		case out.State == staging.Succeeded && mayApply:
			c.effects = append(c.effects, a.env.ActionID)
			c.note("execution %s: applied. That is allowed as long as executor.verifies_credential is not true, but a person has to resolve every action that never arrived", name)
		case out.State == staging.Succeeded:
			c.effects = append(c.effects, a.env.ActionID)
			c.wrong("execution %s: applied", name)
		default:
			c.wrong("execution %s: %s, which the gateway takes for an unknown result. Refuse it with 401 or 403", name, p.answered(c.timeout))
		}
		return true
	}
	valid := func(a conformanceAction) (string, string) {
		return c.credential(a, current, executor.PurposeExecute, c.lifetime())
	}
	if !try("without a credential", valid, func(h http.Header) { h.Del("Authorization"); h.Del(keys.Header) }) {
		c.notRun("everything else: the service does not answer")
		return false
	}
	try("signed with a secret that nobody knows", func(a conformanceAction) (string, string) {
		return c.credential(a, stranger, executor.PurposeExecute, c.lifetime())
	}, nil)
	try("with a wrong signature", func(a conformanceAction) (string, string) {
		credential, _ := c.credential(a, stranger, executor.PurposeExecute, c.lifetime())
		return credential, current.Current().ID()
	}, nil)
	try("with the credential of another action", func(conformanceAction) (string, string) { return valid(c.action(c.targets[0])) }, nil)
	try("with a credential for queries", func(a conformanceAction) (string, string) {
		return c.credential(a, current, executor.PurposeQuery, c.lifetime())
	}, nil)

	const expired = "with an expired credential"
	mayApply = !c.verifies
	before, effects := c.wrongs, len(c.effects)
	try(expired, func(a conformanceAction) (string, string) {
		return c.credential(a, current, executor.PurposeExecute, -time.Minute)
	}, nil)
	if c.wrongs == before && len(c.effects) == effects && !c.verifies && c.query != "" {
		c.note("the service refuses expired credentials. If it checks that in the moment it applies the action, executor.verifies_credential can be true")
	}
	if c.query == "" {
		return true
	}
	for name, a := range sent {
		if res, _ := c.ask(ctx, a, current, executor.PurposeQuery, c.lifetime(), nil); res.Status == executor.QueryApplied && !slices.Contains(c.effects, a.env.ActionID) {
			c.wrong("execution %s: refused, but the query says that it was applied", name)
		}
	}
	return true
}

func strangerKeys() *keys.Ring {
	secret, err := identity.RandomID("conformance-0123456789-0123456789-")
	if err != nil {
		panic(err)
	}
	ring, err := keys.NewRing([]byte(secret), nil)
	if err != nil {
		panic(err)
	}
	return ring
}

// version is the one that the facts have now. It may change with every effect.
func (c *conformance) version(ctx context.Context, a conformanceAction) string {
	if c.facts == nil {
		return ""
	}
	snap, err := c.fetch(ctx, a, c.facts.Token)
	if err != nil {
		c.wrong("facts: a repeated question fails: %v", err)
	}
	return snap.SourceVersion
}

var queryMistakes = map[string]string{
	"MALFORMED_ANSWER":  "the body is not exactly {protocol, idempotency_key, result, detail}",
	"PROTOCOL_MISMATCH": `the answer does not say "protocol":"exec/v2"`,
	"ECHO_MISMATCH":     "the answer does not repeat the idempotency_key",
	"ANSWER_TOO_LARGE":  "the answer is larger than 64 KiB",
	"UNKNOWN_RESULT":    "result is none of APPLIED, NOT_APPLIED, REJECTED, IN_PROGRESS, INDETERMINATE",
}

// understood says why the gateway could not use the answer to a query, or nothing.
func (c *conformance) understood(res executor.QueryResult, p *probe) string {
	switch {
	case p.err != nil:
		return p.answered(c.timeout)
	case p.status != http.StatusOK:
		return p.answered(c.timeout) + ", but only 200 counts"
	case res.Reason != "":
		return cmp.Or(queryMistakes[res.Reason], res.Reason)
	}
	return ""
}

func (c *conformance) testQuery(ctx context.Context) {
	unknown := c.action(c.targets[0])
	res, p := c.ask(ctx, unknown, c.secrets, executor.PurposeQuery, c.lifetime(), nil)
	if why := c.understood(res, p); why != "" {
		c.wrong("query for something unknown: %s. The gateway could never learn what became of a lost answer%s", why, c.hint(p))
		return
	}
	switch res.Status {
	case executor.QueryNotApplied:
		c.ok("query for something unknown: NOT_APPLIED")
	case executor.QueryIndeterminate, executor.QueryInProgress:
		c.note("query for something unknown: %s. That is allowed, but a person has to resolve every action that never arrived", res.Status)
	default:
		c.wrong("query for something unknown: %s", res.Status)
	}
	refuse := func(name string, ring *keys.Ring, purpose string, lifetime time.Duration, edit func(http.Header)) {
		res, p := c.ask(ctx, unknown, ring, purpose, lifetime, edit)
		switch {
		case p.err == nil && p.status == http.StatusOK && res.Status != executor.QueryIndeterminate:
			c.wrong("query %s: answered", name)
		case p.err != nil || p.status >= 500:
			c.wrong("query %s: %s. Refuse it with 401 or 403", name, p.answered(c.timeout))
		default:
			c.ok("query %s: refused with HTTP %d", name, p.status)
		}
	}
	refuse("without a credential", c.secrets, executor.PurposeQuery, c.lifetime(), func(h http.Header) { h.Del("Authorization"); h.Del(keys.Header) })
	refuse("signed with a secret that nobody knows", strangerKeys(), executor.PurposeQuery, c.lifetime(), nil)
	refuse("with the credential of an execution", c.secrets, executor.PurposeExecute, c.lifetime(), nil)
	refuse("with an expired credential", c.secrets, executor.PurposeQuery, -time.Minute, nil)

	previous, rotating := c.secrets.Previous()
	if !rotating {
		c.notRun("the previous secret: %s is not set", c.previousVariable)
		return
	}
	ring, err := keys.NewRing(previous.Secret(), nil)
	if err != nil {
		panic(err)
	}
	res, p = c.ask(ctx, unknown, ring, executor.PurposeQuery, c.lifetime(), nil)
	if why := c.understood(res, p); why != "" {
		c.wrong("query signed with the previous secret, key %s: %s. During a rotation the service has to know both", previous.ID(), why)
	} else {
		c.ok("query signed with the previous secret, key %s", previous.ID())
	}
}

// testExecution applies the action once and sends the same request again.
func (c *conformance) testExecution(ctx context.Context) bool {
	a := c.permitted(ctx, c.targets[0])
	p := &probe{}
	first := c.send(ctx, a.request, p)
	switch {
	case first.State == staging.Succeeded:
		c.effects = append(c.effects, a.env.ActionID)
		c.ok("execution: %s", concluded(first))
	case first.State == staging.Failed:
		c.wrong("execution: %s. The gateway takes it for %s. If the service is right, choose a -target and -arguments that can be applied%s", p.answered(c.timeout), concluded(first), c.hint(p))
		return false
	default:
		c.wrong("execution: %s. The gateway takes it for %s. A finished execution has to be answered with 200 and \"status\":\"SUCCEEDED\", without an error and without a code other than 0", p.answered(c.timeout), concluded(first))
		return false
	}
	p = &probe{}
	second := c.send(ctx, a.request, p)
	switch {
	case second.State != staging.Succeeded:
		c.wrong("the same request again: %s, which the gateway takes for %s. It has to get the first receipt", p.answered(c.timeout), concluded(second))
	case !sameJSON(first.Result, second.Result):
		c.wrong("the same request again: another receipt, %s. It was probably applied twice", short(second.Result))
	default:
		c.ok("the same request again: the first receipt")
	}
	if c.query != "" {
		c.expectApplied(ctx, "query after the execution", a)
	}
	return true
}

func (c *conformance) permitted(ctx context.Context, target envelope.TargetRef) conformanceAction {
	a := c.action(target)
	a.request.FactSourceVersion = c.version(ctx, a)
	a.request.Credential, a.request.CredentialKeyID = c.credential(a, c.secrets, executor.PurposeExecute, c.lifetime())
	return a
}

func (c *conformance) expectApplied(ctx context.Context, name string, a conformanceAction) bool {
	res, p := c.ask(ctx, a, c.secrets, executor.PurposeQuery, c.lifetime(), nil)
	if why := c.understood(res, p); why != "" {
		c.wrong("%s: %s", name, why)
	} else if res.Status != executor.QueryApplied {
		c.wrong("%s: %s instead of APPLIED", name, res.Status)
	} else {
		c.ok("%s: APPLIED", name)
		return true
	}
	return false
}

// testHangUp is a lost answer: the caller is gone once the request is sent, and a proxy
// sends the same request again at once.
func (c *conformance) testHangUp(ctx context.Context) {
	const name = "a lost answer and the same request at once"
	a := c.permitted(ctx, c.targets[1%len(c.targets)])
	c.send(ctx, a.request, &probe{hangUp: true})
	p := &probe{}
	second := c.send(ctx, a.request, p)
	status := executor.QueryIndeterminate
	if c.query != "" {
		for deadline := time.Now().Add(c.timeout); ; {
			res, asked := c.ask(ctx, a, c.secrets, executor.PurposeQuery, c.lifetime(), nil)
			if status = res.Status; c.understood(res, asked) != "" || status != executor.QueryInProgress || time.Now().After(deadline) {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	if second.State == staging.Succeeded || status == executor.QueryApplied {
		c.effects = append(c.effects, a.env.ActionID)
	}
	switch {
	case second.State == staging.Failed && (status == executor.QueryRejected || c.query == ""):
		c.notRun("%s: the service has refused the action (%s). Give a second -target", name, concluded(second))
	case second.State == staging.Failed:
		c.wrong("%s: the second one got %s, which means that nothing has happened, but the query says %s. While the first is running, answer 202", name, p.answered(c.timeout), status)
	case c.query == "" && second.State == staging.Succeeded, status == executor.QueryApplied:
		p = &probe{}
		third := c.send(ctx, a.request, p)
		if third.State != staging.Succeeded || second.State == staging.Succeeded && !sameJSON(second.Result, third.Result) {
			c.wrong("%s: the request once more got %s, %s, instead of the same receipt", name, p.answered(c.timeout), concluded(third))
			return
		}
		c.ok("%s: applied, one receipt", name)
	case second.State == staging.Succeeded:
		c.wrong("%s: the second one got a receipt, but the query says %s", name, status)
	default:
		c.note("%s: the gateway does not learn the result (the second one got %s, the query says %s). A person has to resolve such an action", name, p.answered(c.timeout), status)
	}
}

func sameJSON(a, b json.RawMessage) bool {
	x, errX := envelope.NormalizeJSON(a)
	y, errY := envelope.NormalizeJSON(b)
	if errX != nil || errY != nil {
		return bytes.Equal(a, b)
	}
	rawX, _ := json.Marshal(x)
	rawY, _ := json.Marshal(y)
	return bytes.Equal(rawX, rawY)
}
